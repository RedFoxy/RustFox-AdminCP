"""Public pages: email confirmation, forgotten password, password reset, and the language switch."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import accounts, client_config, i18n, turnstile
from .config import get_settings
from .db import get_db, utcnow
from .models import LoginAttempt
from .security import ip_blocked, ip_key, password_problem, record_attempt
from .web import audit, client_ip, load_session, pre_ok, render_with_pre, set_lang_cookie

router = APIRouter(prefix="/account")
misc_router = APIRouter()
MAX_RESET_REQUESTS_PER_IP_HOUR = 10
RESET_ACTION = "password_reset"


def _page(request: Request, template: str, ctx: dict | None = None, status: int = 200):
    resp = render_with_pre(request, template, {"site_key": get_settings().turnstile_site_key, **(ctx or {})},
                           status, max_age=1800)
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


# ---------------------------------------------------------------- email confirmation

@router.get(accounts.VERIFY_PATH.removeprefix("/account"))
def verify_form(request: Request):
    return _page(request, "account_verify.html")


@router.post(accounts.VERIFY_PATH.removeprefix("/account"))
def verify_submit(request: Request, token: str = Form("", max_length=200), pre: str = Form("", max_length=100),
                  db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not pre_ok(request, pre):
        return _page(request, "account_verify.html", {"error": "This page expired: open the link from the email again."}, 400)
    if ip_blocked(db, ip):
        return _page(request, "account_verify.html", {"error": "Too many failed attempts. Please try again later."}, 429)
    t = accounts.valid_token(db, token, "verify")
    user = accounts.confirm_email(db, t) if t else None
    if not user:
        record_attempt(db, "email", "", ip, False, "verify_token")
        db.commit()
        return _page(request, "account_verify.html", {
            "error": "This link isn't valid, was already used or has expired. Ask your administrator to send a new one."}, 400)
    record_attempt(db, "email", user.username, ip, True, "email_verified")
    audit(db, request, user, "email_verified", user.email)
    db.commit()
    return _page(request, "account_verify.html", {"done": True, "username": user.username})


# ---------------------------------------------------------------- forgotten password

@router.get(accounts.FORGOT_PATH.removeprefix("/account"))
def forgot_form(request: Request):
    return _page(request, "account_forgot.html", {"action": RESET_ACTION, "mail_ok": get_settings().mail_configured})


@router.post(accounts.FORGOT_PATH.removeprefix("/account"))
async def forgot_submit(request: Request, bg: BackgroundTasks, email: str = Form("", max_length=254),
                        pre: str = Form("", max_length=100),
                        cf_token: str = Form("", alias="cf-turnstile-response", max_length=4096),
                        db: Session = Depends(get_db)):
    ip = client_ip(request)
    ctx = {"action": RESET_ACTION, "mail_ok": get_settings().mail_configured}
    if not pre_ok(request, pre):
        return _page(request, "account_forgot.html", {**ctx, "error": "This page expired, please try again."}, 400)
    if ip_blocked(db, ip):
        return _page(request, "account_forgot.html", {**ctx, "error": "Too many failed attempts. Please try again later."}, 429)
    if not await turnstile.verify(cf_token, ip, RESET_ACTION):
        record_attempt(db, "reset", "", ip, False, "captcha")
        db.commit()
        return _page(request, "account_forgot.html", {**ctx, "error": "The anti-bot check didn't pass, please try again."}, 400)
    # The response is always the same (and the email is sent in the background): nobody can find out which addresses exist.
    since = utcnow() - timedelta(hours=1)
    recent = db.scalar(select(func.count()).select_from(LoginAttempt).where(
        LoginAttempt.source == "reset", LoginAttempt.ip_key == ip_key(ip), LoginAttempt.created_at >= since)) or 0
    record_attempt(db, "reset", "", ip, True, "request")
    if recent < MAX_RESET_REQUESTS_PER_IP_HOUR:
        user = accounts.find_for_reset(db, email)
        if user:
            accounts.send_later(bg, accounts.reset_mail(db, user, ip))
    db.commit()
    return _page(request, "account_forgot.html", {**ctx, "sent": True})


# ---------------------------------------------------------------- new password

@router.get(accounts.RESET_PATH.removeprefix("/account"))
def reset_form(request: Request):
    return _page(request, "account_reset.html", {"action": RESET_ACTION})


@router.post(accounts.RESET_PATH.removeprefix("/account"))
async def reset_submit(request: Request, bg: BackgroundTasks, token: str = Form("", max_length=200),
                       password: str = Form("", max_length=256), password2: str = Form("", max_length=256),
                       pre: str = Form("", max_length=100),
                       cf_token: str = Form("", alias="cf-turnstile-response", max_length=4096),
                       db: Session = Depends(get_db)):
    ip = client_ip(request)
    ctx = {"action": RESET_ACTION}
    if not pre_ok(request, pre):
        return _page(request, "account_reset.html", {**ctx, "error": "This page expired: open the link from the email again."}, 400)
    if ip_blocked(db, ip):
        return _page(request, "account_reset.html", {**ctx, "error": "Too many failed attempts. Please try again later."}, 429)
    if not await turnstile.verify(cf_token, ip, RESET_ACTION):
        record_attempt(db, "reset", "", ip, False, "captcha")
        db.commit()
        return _page(request, "account_reset.html", {**ctx, "error": "The anti-bot check didn't pass, please try again.",
                                                     "token": token if len(token) <= 200 else ""}, 400)
    t = accounts.valid_token(db, token, "reset")
    user = db.get(accounts.User, t.user_id) if t else None
    if not t or not user or not user.active or accounts.normalize_email(user.email) != t.email:
        record_attempt(db, "reset", "", ip, False, "reset_token")
        db.commit()
        return _page(request, "account_reset.html", {**ctx, "invalid": True,
                     "error": "This link isn't valid, was already used or has expired: ask for a new one."}, 400)
    err = password_problem(password, user.username)
    if not err and password != password2:
        err = "The two passwords don't match."
    if err:  # the link stays valid: the user can try again
        return _page(request, "account_reset.html", {**ctx, "error": err, "token": token}, 400)
    accounts.invalidate_tokens(db, user.id, "reset")
    accounts.set_password(db, user, password, unlock_user=True)
    user.must_change_password = False
    record_attempt(db, "reset", user.username, ip, True, "password_reset")
    audit(db, request, user, "password_reset", "with the emailed link")
    db.commit()
    accounts.send_later(bg, accounts.password_changed_mail(user, ip))
    return _page(request, "account_reset.html", {**ctx, "done": True})


# ---------------------------------------------------------------- old Italian paths (links sent before 2026.12.3)
# A redirect keeps the #t=... fragment, so old confirmation and reset links keep working.

_OLD_PATHS = {
    "/accesso/verifica-email": accounts.VERIFY_PATH,
    "/accesso/reimposta-password": accounts.RESET_PATH,
    "/accesso/password-dimenticata": accounts.FORGOT_PATH,
    client_config.OLD_DOWNLOAD_PATH: client_config.DOWNLOAD_PATH,
}


def _old_path(target: str):
    def go():
        return RedirectResponse(target, status_code=301)
    return go


for _old, _new in _OLD_PATHS.items():
    misc_router.add_api_route(_old, _old_path(_new), methods=["GET"], include_in_schema=False)


# ---------------------------------------------------------------- language switch

def _safe_next(url: str) -> str:
    """Only paths on this site: no scheme, no //host, no backslashes or control characters."""
    if (not url or not url.startswith("/") or url.startswith("//") or "\\" in url
            or any(ord(c) < 32 for c in url) or len(url) > 500):
        return "/admin/"
    return url


@misc_router.get("/lang/{code}")
def set_language(code: str, request: Request, next: str = "/admin/", db: Session = Depends(get_db)):
    target = _safe_next(next)
    if not i18n.valid(code):
        return RedirectResponse(target, status_code=303)
    sess = load_session(request, db)
    if sess and sess.stage == "full" and sess.user.language != code:
        sess.user.language = code
        db.commit()
    return set_lang_cookie(RedirectResponse(target, status_code=303), code)
