"""Panel sign-in: password + Turnstile -> TOTP (required) -> full session."""
from __future__ import annotations

import base64
import io

import qrcode
import qrcode.image.svg
from fastapi import BackgroundTasks, APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy.orm import Session

from . import accounts, turnstile
from .mailer import send_quietly
from .config import get_settings
from .db import get_db
from .models import AdminSession, User
from .security import (
    check_totp, consteq, ip_blocked, maybe_rehash, new_token, new_totp_secret,
    record_attempt, register_failure, register_success, token_hash, totp_uri,
    user_locked, verify_password,
)
from .web import audit, client_ip, load_session, redirect, render, same_origin

router = APIRouter(prefix="/admin")

MAX_TOTP_ATTEMPTS = 5
GENERIC_ERR = "Wrong credentials, or the check didn't pass."


def _set_cookie(resp, name: str, value: str, max_age: int | None = None):
    s = get_settings()
    resp.set_cookie(name, value, max_age=max_age, path="/", secure=s.cookie_secure,
                    httponly=True, samesite="strict")


def _login_page(request: Request, error: str = "", status: int = 200):
    s = get_settings()
    pre = new_token()
    resp = render(request, "login.html", {"error": error, "pre": pre, "test_keys": s.turnstile_is_test,
                                          "site_key": s.turnstile_site_key,
                                          "action": turnstile.ACTION}, status=status)
    _set_cookie(resp, s.pre_cookie, pre, max_age=900)
    return resp


@router.get("/login")
def login_form(request: Request, db: Session = Depends(get_db)):
    sess = load_session(request, db)
    if sess and sess.stage == "full":
        return redirect("/admin/")
    return _login_page(request)


@router.post("/login")
async def login_submit(
    request: Request,
    bg: BackgroundTasks,
    username: str = Form("", max_length=64),
    password: str = Form("", max_length=256),
    pre: str = Form("", max_length=100),
    cf_token: str = Form("", alias="cf-turnstile-response", max_length=4096),
    db: Session = Depends(get_db),
):
    s = get_settings()
    ip = client_ip(request)
    username = username.strip().lower()

    cookie_pre = request.cookies.get(s.pre_cookie, "")
    if not same_origin(request) or not pre or not consteq(pre, cookie_pre):
        return _login_page(request, "The form expired, please try again.", 400)

    if ip_blocked(db, ip):
        record_attempt(db, "admin", username, ip, False, "ip_blocked")
        db.commit()
        return _login_page(request, "Too many failed attempts from this address. Please try again later.", 429)

    if not await turnstile.verify(cf_token, ip):
        record_attempt(db, "admin", username, ip, False, "captcha")
        db.commit()
        return _login_page(request, GENERIC_ERR, 400)

    user = db.query(User).filter_by(username=username).one_or_none()
    if user_locked(user):
        verify_password(None, password)  # constant time
        record_attempt(db, "admin", username, ip, False, "locked")
        db.commit()
        return _login_page(request, GENERIC_ERR, 400)

    ok = verify_password(user, password)
    if not ok or not user or not user.active:
        register_failure(user)
        record_attempt(db, "admin", username, ip, False, "bad_credentials" if not ok else "disabled")
        db.commit()
        return _login_page(request, GENERIC_ERR, 400)
    if not accounts.can_use_account(user):
        # correct password but email not confirmed yet: resend the email (with an hourly limit)
        mail = accounts.verification_mail(db, user, ip) if get_settings().mail_configured else None
        if mail:
            bg.add_task(send_quietly, *mail)
        record_attempt(db, "admin", username, ip, False, "email_unverified")
        db.commit()
        return _login_page(request, "This account isn't active yet: confirm your email address with the link we "
                                    "sent you (check your spam folder too).", 400)

    maybe_rehash(user, password)
    tok = new_token()
    sess = AdminSession(
        token_hash=token_hash(tok), user_id=user.id,
        stage="totp" if user.totp_enabled else "setup",
        csrf_token=new_token(), ip=ip,
        user_agent=request.headers.get("user-agent", "")[:255],
    )
    if sess.stage == "setup":
        sess.pending_totp_secret = new_totp_secret()
    # only one "half-open" session per user: no parallel 2FA attempts
    db.query(AdminSession).filter(AdminSession.user_id == user.id, AdminSession.stage != "full").delete()
    db.add(sess)
    record_attempt(db, "admin", username, ip, True, "password_ok")
    db.commit()
    resp = redirect("/admin/2fa" if sess.stage == "totp" else "/admin/2fa/setup")
    _set_cookie(resp, s.admin_cookie, tok)
    resp.delete_cookie(s.pre_cookie, path="/")
    return resp


def _partial_session(request: Request, db: Session, stage: str) -> AdminSession:
    sess = load_session(request, db)
    if not sess or sess.stage != stage:
        raise HTTPException(303, headers={"Location": "/admin/login"})
    if user_locked(sess.user) or ip_blocked(db, client_ip(request)):
        db.delete(sess)
        db.commit()
        raise HTTPException(303, headers={"Location": "/admin/login"})
    return sess


def _promote(request: Request, db: Session, sess: AdminSession, step: int):
    """2FA passed: new session (rotated token) in the 'full' state."""
    s = get_settings()
    user = sess.user
    user.totp_last_step = step
    register_success(user)
    db.delete(sess)
    tok = new_token()
    db.add(AdminSession(token_hash=token_hash(tok), user_id=user.id, stage="full",
                        csrf_token=new_token(), ip=sess.ip, user_agent=sess.user_agent))
    record_attempt(db, "admin", user.username, client_ip(request), True, "login")
    audit(db, request, user, "login")
    db.commit()
    resp = redirect("/admin/")
    _set_cookie(resp, s.admin_cookie, tok)
    return resp


def _totp_failure(request: Request, db: Session, sess: AdminSession, template: str, ctx: dict):
    sess.totp_attempts += 1
    user = sess.user
    record_attempt(db, "admin", user.username, client_ip(request), False, "totp")
    register_failure(user)  # wrong codes count towards the user lockout
    if sess.totp_attempts >= MAX_TOTP_ATTEMPTS or user_locked(user):
        db.delete(sess)
        db.commit()
        return redirect("/admin/login")
    db.commit()
    request.state.admin = sess
    return render(request, template, {**ctx, "error": "That code isn't valid."}, status=400)


@router.get("/2fa")
def totp_form(request: Request, db: Session = Depends(get_db)):
    sess = _partial_session(request, db, "totp")
    request.state.admin = sess
    return render(request, "totp.html")


@router.post("/2fa")
async def totp_submit(request: Request, code: str = Form("", max_length=12),
                      csrf: str = Form("", max_length=100), db: Session = Depends(get_db)):
    sess = _partial_session(request, db, "totp")
    if not same_origin(request) or not consteq(csrf, sess.csrf_token):
        raise HTTPException(403)
    user = sess.user
    step = check_totp(user.totp_secret or "", code, user.totp_last_step)
    if step is None:
        return _totp_failure(request, db, sess, "totp.html", {})
    return _promote(request, db, sess, step)


def _qr_data_uri(uri: str) -> str:
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


def _setup_ctx(sess: AdminSession) -> dict:
    uri = totp_uri(sess.pending_totp_secret or "", sess.user.username)
    return {"secret": sess.pending_totp_secret, "qr": _qr_data_uri(uri)}


@router.get("/2fa/setup")
def totp_setup_form(request: Request, db: Session = Depends(get_db)):
    sess = _partial_session(request, db, "setup")
    request.state.admin = sess
    return render(request, "totp_setup.html", _setup_ctx(sess))


@router.post("/2fa/setup")
async def totp_setup_submit(request: Request, code: str = Form("", max_length=12),
                            csrf: str = Form("", max_length=100), db: Session = Depends(get_db)):
    sess = _partial_session(request, db, "setup")
    if not same_origin(request) or not consteq(csrf, sess.csrf_token):
        raise HTTPException(403)
    step = check_totp(sess.pending_totp_secret or "", code, 0)
    if step is None:
        return _totp_failure(request, db, sess, "totp_setup.html", _setup_ctx(sess))
    user = sess.user
    user.totp_secret = sess.pending_totp_secret
    user.totp_enabled = True
    audit(db, request, user, "totp_enabled")
    return _promote(request, db, sess, step)


@router.post("/logout")
async def logout(request: Request, csrf: str = Form("", max_length=100), db: Session = Depends(get_db)):
    s = get_settings()
    sess = load_session(request, db)
    if sess and same_origin(request) and consteq(csrf, sess.csrf_token):
        audit(db, request, sess.user, "logout")
        db.delete(sess)
        db.commit()
    resp = redirect("/admin/login")
    resp.delete_cookie(s.admin_cookie, path="/")
    return resp


