"""Admin panel pages (all require a full session + CSRF on POSTs)."""
from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from fastapi import BackgroundTasks

from . import accounts, addressbook, client_config, i18n
from .mailer import normalize_email, send_quietly
from .config import get_settings
from .db import get_db, utcnow
from .models import (
    AbBook, AbPeer, AdminLog, AdminSession, AuditAlarm, AuditConn, AuditFile, ClientToken,
    Device, Group, LoginAttempt, User,
)
from .security import (
    check_totp, hash_password, password_problem, verify_password,
)
from .visibility import can_see_device, visible_devices_stmt, visible_rd_ids
from .web import audit, check_csrf, client_ip, redirect, render, require_admin

router = APIRouter(prefix="/admin", dependencies=[Depends(check_csrf)])
ADMIN = [Depends(require_admin)]   # Administrator level only

PAGE = 50


def _page(request: Request) -> int:
    try:
        return max(1, int(request.query_params.get("p", "1")))
    except ValueError:
        return 1


def _online_cutoff():
    return utcnow() - timedelta(seconds=get_settings().online_seconds)


def _me(request: Request) -> User:
    return request.state.admin.user


# ---------------------------------------------------------------- dashboard

@router.get("/")
def dashboard(request: Request, db: Session = Depends(get_db)):
    cutoff = _online_cutoff()
    me = _me(request)
    if not me.is_admin:
        return _user_dashboard(request, db, me, cutoff)
    stats = {
        "devices": db.scalar(select(func.count()).select_from(Device)),
        "online": db.scalar(select(func.count()).select_from(Device).where(Device.last_seen >= cutoff)),
        "users": db.scalar(select(func.count()).select_from(User)),
        "tokens": db.scalar(select(func.count()).select_from(ClientToken).where(
            ClientToken.revoked.is_(False), ClientToken.expires_at > utcnow())),
        "conns_24h": db.scalar(select(func.count()).select_from(AuditConn).where(
            AuditConn.created_at >= utcnow() - timedelta(hours=24))),
        "fails_24h": db.scalar(select(func.count()).select_from(LoginAttempt).where(
            LoginAttempt.success.is_(False), LoginAttempt.created_at >= utcnow() - timedelta(hours=24))),
    }
    recent = db.scalars(select(AuditConn).order_by(AuditConn.id.desc()).limit(10)).all()
    return render(request, "dashboard.html", {"stats": stats, "recent": recent})


def _user_dashboard(request: Request, db: Session, me: User, cutoff):
    devs = db.scalars(visible_devices_stmt(me)).all()
    ids = {d.rd_id for d in devs}
    conns = _conn_filter(select(AuditConn), AuditConn, ids)
    stats = {
        "devices": len(devs),
        "online": sum(1 for d in devs if d.last_seen and d.last_seen >= cutoff),
        "tokens": db.scalar(select(func.count()).select_from(ClientToken).where(
            ClientToken.user_id == me.id, ClientToken.revoked.is_(False), ClientToken.expires_at > utcnow())),
        "conns_24h": db.scalar(select(func.count()).select_from(
            conns.where(AuditConn.created_at >= utcnow() - timedelta(hours=24)).subquery())),
        "fails_24h": db.scalar(select(func.count()).select_from(LoginAttempt).where(
            LoginAttempt.username == me.username, LoginAttempt.success.is_(False),
            LoginAttempt.created_at >= utcnow() - timedelta(hours=24))),
    }
    recent = db.scalars(conns.order_by(AuditConn.id.desc()).limit(10)).all()
    return render(request, "dashboard.html", {"stats": stats, "recent": recent})


def _conn_filter(stmt, model, ids: set[str]):
    """Events involving the visible devices: connections to them or started from them."""
    if hasattr(model, "peer_id"):
        return stmt.where(or_(model.rd_id.in_(ids), model.peer_id.in_(ids)))
    return stmt.where(model.rd_id.in_(ids))


def _visible_device(request: Request, db: Session, dev_id: int) -> Device:
    dev = db.get(Device, dev_id) or _404()
    if not can_see_device(_me(request), dev):
        _404()
    return dev


# ---------------------------------------------------------------- devices

@router.get("/devices")
def devices(request: Request, q: str = "", db: Session = Depends(get_db)):
    stmt = visible_devices_stmt(_me(request))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Device.rd_id.like(like), Device.hostname.like(like),
                              Device.alias.like(like), Device.os_username.like(like), Device.note.like(like)))
    rows = db.scalars(stmt.order_by(Device.last_seen.desc().nulls_last())).all()
    return render(request, "devices.html", {"rows": rows, "q": q, "cutoff": _online_cutoff()})


@router.get("/devices/{dev_id}")
def device_detail(request: Request, dev_id: int, db: Session = Depends(get_db)):
    dev = _visible_device(request, db, dev_id)
    try:
        sysinfo = json.dumps(json.loads(dev.sysinfo_json or "{}"), indent=2, ensure_ascii=False)
    except ValueError:
        sysinfo = dev.sysinfo_json
    conns = db.scalars(select(AuditConn).where(AuditConn.rd_id == dev.rd_id)
                       .order_by(AuditConn.id.desc()).limit(20)).all()
    return render(request, "device.html", {
        "dev": dev, "sysinfo": sysinfo, "conns": conns, "cutoff": _online_cutoff(),
        "users": db.scalars(select(User).order_by(User.username)).all(),
        "groups": db.scalars(select(Group).order_by(Group.name)).all(),
    })


@router.post("/devices/{dev_id}")
def device_save(request: Request, dev_id: int, alias: str = Form("", max_length=128),
                note: str = Form("", max_length=255), user_id: str = Form(""),
                group_id: str = Form(""), db: Session = Depends(get_db)):
    dev = _visible_device(request, db, dev_id)
    dev.alias, dev.note = alias.strip(), note.strip()
    if _me(request).is_admin:  # assignment to user/group: admins only
        dev.user_id = _opt_fk(db, User, user_id)
        dev.group_id = _opt_fk(db, Group, group_id)
    audit(db, request, _me(request), "device_edit", f"{dev.rd_id} alias={dev.alias!r}")
    db.commit()
    return redirect(f"/admin/devices/{dev_id}?m=saved")


@router.post("/devices/{dev_id}/disconnect")
def device_disconnect(request: Request, dev_id: int, db: Session = Depends(get_db)):
    dev = _visible_device(request, db, dev_id)
    dev.pending_disconnect = dev.active_conns or "[]"
    audit(db, request, _me(request), "device_disconnect", f"{dev.rd_id} conns={dev.active_conns}")
    db.commit()
    return redirect(f"/admin/devices/{dev_id}?m=disconnect")


@router.post("/devices/{dev_id}/delete", dependencies=ADMIN)
def device_delete(request: Request, dev_id: int, db: Session = Depends(get_db)):
    dev = db.get(Device, dev_id) or _404()
    audit(db, request, _me(request), "device_delete", dev.rd_id)
    db.delete(dev)
    db.commit()
    return redirect("/admin/devices?m=deleted")


# ---------------------------------------------------------------- users

@router.get("/users", dependencies=ADMIN)
def users(request: Request, db: Session = Depends(get_db)):
    rows = db.scalars(select(User).order_by(User.username)).all()
    return render(request, "users.html", {"rows": rows})


@router.get("/users/new", dependencies=ADMIN)
def user_new(request: Request, db: Session = Depends(get_db)):
    return render(request, "user_form.html", {"u": None, "groups": _groups(db)})


@router.post("/users/new", dependencies=ADMIN)
def user_create(request: Request, bg: BackgroundTasks, username: str = Form(..., max_length=64),
                display_name: str = Form("", max_length=128), email: str = Form("", max_length=255),
                note: str = Form("", max_length=255), password: str = Form(..., max_length=256),
                group_id: str = Form(""), is_admin: str = Form(""), must_change: str = Form(""),
                language: str = Form("", max_length=8), db: Session = Depends(get_db)):
    username = username.strip().lower()
    language = language if i18n.valid(language) else ""
    email = normalize_email(email)
    err = (_username_problem(db, username) or accounts.email_problem(db, email)
           or password_problem(password, username))
    if err:
        return render(request, "user_form.html", {"u": None, "groups": _groups(db), "error": err,
                                                  "form": {"username": username, "display_name": display_name,
                                                           "email": email, "note": note, "language": language}}, 400)
    u = User(username=username, display_name=display_name.strip(), email=email, note=note.strip(),
             password_hash=hash_password(password), is_admin=bool(is_admin), must_change_password=bool(must_change),
             group_id=_opt_fk(db, Group, group_id), language=language)
    db.add(u)
    db.flush()
    mail = accounts.verification_mail(db, u, client_ip(request)) if get_settings().mail_configured else None
    if mail:
        bg.add_task(send_quietly, *mail)
    audit(db, request, _me(request), "user_create", f"{username} admin={bool(is_admin)} email={email}")
    db.commit()
    return redirect(f"/admin/users/{u.id}?m=" + ("verify_sent" if mail else "created_nomail"))


@router.get("/users/{uid}", dependencies=ADMIN)
def user_edit(request: Request, uid: int, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    tokens = db.scalars(select(ClientToken).where(ClientToken.user_id == uid)
                        .order_by(ClientToken.id.desc()).limit(50)).all()
    book = db.scalar(select(AbBook).where(AbBook.personal.is_(True), AbBook.owner_id == uid))
    ab_count = db.scalar(select(func.count()).select_from(AbPeer).where(AbPeer.book_id == book.id)) if book else 0
    return render(request, "user_form.html", {"u": u, "groups": _groups(db), "tokens": tokens,
                                              "ab_count": ab_count})


@router.post("/users/{uid}", dependencies=ADMIN)
def user_save(request: Request, bg: BackgroundTasks, uid: int, display_name: str = Form("", max_length=128),
              email: str = Form("", max_length=255), note: str = Form("", max_length=255),
              group_id: str = Form(""), is_admin: str = Form(""), active: str = Form(""),
              language: str = Form("", max_length=8), db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    me = _me(request)
    if u.id == me.id and (not is_admin or not active):
        return render(request, "user_form.html", {"u": u, "groups": _groups(db),
                                                  "error": "You can't remove your own administrator rights or deactivate yourself."}, 400)
    email = normalize_email(email)
    if email or not u.verification_exempt:
        err = accounts.email_problem(db, email, exclude_uid=u.id)
        if err:
            return render(request, "user_form.html", {"u": u, "groups": _groups(db), "error": err}, 400)
    mail = None
    if accounts.set_email(u, email) and get_settings().mail_configured:
        db.flush()
        mail = accounts.verification_mail(db, u, client_ip(request))
        if mail:
            bg.add_task(send_quietly, *mail)
    u.display_name, u.note = display_name.strip(), note.strip()
    u.language = language if i18n.valid(language) else ""
    u.group_id = _opt_fk(db, Group, group_id)
    was_active, was_admin = u.active, u.is_admin
    u.is_admin, u.active = bool(is_admin), bool(active)
    if (was_active and not u.active) or was_admin != u.is_admin:
        db.query(AdminSession).filter(AdminSession.user_id == u.id).delete()
    if was_active and not u.active:
        _revoke_all(db, u.id)
    audit(db, request, me, "user_edit", f"{u.username} admin={u.is_admin} active={u.active}")
    db.commit()
    return redirect(f"/admin/users/{uid}?m=" + ("verify_sent" if mail else "saved"))


@router.post("/users/{uid}/send-verification", dependencies=ADMIN)
def user_send_verification(request: Request, bg: BackgroundTasks, uid: int, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    if not get_settings().mail_configured:
        return redirect(f"/admin/users/{uid}?m=nomail")
    mail = accounts.verification_mail(db, u, client_ip(request))
    if not mail:
        return redirect(f"/admin/users/{uid}?m=verify_limit")
    bg.add_task(send_quietly, *mail)
    audit(db, request, _me(request), "user_send_verification", f"{u.username} -> {mail[0]}")
    db.commit()
    return redirect(f"/admin/users/{uid}?m=verify_sent")


@router.post("/users/{uid}/password", dependencies=ADMIN)
def user_password(request: Request, uid: int, password: str = Form(..., max_length=256),
                  must_change: str = Form(""), db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    err = password_problem(password, u.username)
    if err:
        return render(request, "user_form.html", {"u": u, "groups": _groups(db), "error": err}, 400)
    u.password_hash = hash_password(password)
    u.password_changed_at = utcnow()
    u.must_change_password = bool(must_change) and u.id != _me(request).id
    u.locked_until, u.failed_count = None, 0
    u.client_locked_until, u.client_failed_count = None, 0
    _revoke_all(db, u.id)
    if u.id != _me(request).id:
        db.query(AdminSession).filter(AdminSession.user_id == u.id).delete()
    audit(db, request, _me(request), "user_password", u.username)
    db.commit()
    return redirect(f"/admin/users/{uid}?m=pwd")


@router.post("/users/{uid}/reset-2fa", dependencies=ADMIN)
def user_reset_2fa(request: Request, uid: int, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    u.totp_secret, u.totp_enabled, u.totp_last_step = None, False, 0
    db.query(AdminSession).filter(AdminSession.user_id == u.id).delete()
    audit(db, request, _me(request), "user_reset_2fa", u.username)
    db.commit()
    if u.id == _me(request).id:
        return redirect("/admin/login")
    return redirect(f"/admin/users/{uid}?m=totp_reset")


@router.post("/users/{uid}/delete", dependencies=ADMIN)
def user_delete(request: Request, uid: int, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    if u.id == _me(request).id:
        raise HTTPException(400, "You can't delete yourself")
    audit(db, request, _me(request), "user_delete", u.username)
    addressbook.delete_user_books(db, u.id)
    db.delete(u)
    db.commit()
    return redirect("/admin/users?m=deleted")


# ---------------------------------------------------------------- groups

@router.get("/groups", dependencies=ADMIN)
def groups(request: Request, db: Session = Depends(get_db)):
    rows = db.execute(
        select(Group, func.count(User.id)).outerjoin(User, User.group_id == Group.id)
        .group_by(Group.id).order_by(Group.name)
    ).all()
    return render(request, "groups.html", {"rows": rows})


@router.post("/groups/new", dependencies=ADMIN)
def group_create(request: Request, name: str = Form(..., max_length=64), note: str = Form("", max_length=255),
                 db: Session = Depends(get_db)):
    name = name.strip()
    if not name or db.scalar(select(Group).where(Group.name == name)):
        return redirect("/admin/groups")
    db.add(Group(name=name, note=note.strip()))
    audit(db, request, _me(request), "group_create", name)
    db.commit()
    return redirect("/admin/groups?m=created")


@router.post("/groups/{gid}", dependencies=ADMIN)
def group_save(request: Request, gid: int, name: str = Form(..., max_length=64),
               note: str = Form("", max_length=255), db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    name = name.strip()
    clash = db.scalar(select(Group).where(Group.name == name, Group.id != gid))
    if name and not clash:
        g.name = name
    g.note = note.strip()
    audit(db, request, _me(request), "group_edit", g.name)
    db.commit()
    return redirect("/admin/groups?m=saved")


@router.post("/groups/{gid}/delete", dependencies=ADMIN)
def group_delete(request: Request, gid: int, db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    audit(db, request, _me(request), "group_delete", g.name)
    db.delete(g)
    db.commit()
    return redirect("/admin/groups?m=deleted")


# ---------------------------------------------------------------- client tokens

@router.get("/tokens", dependencies=ADMIN)
def tokens(request: Request, db: Session = Depends(get_db)):
    rows = db.scalars(select(ClientToken).where(ClientToken.revoked.is_(False), ClientToken.expires_at > utcnow())
                      .order_by(ClientToken.last_used_at.desc())).all()
    return render(request, "tokens.html", {"rows": rows})


@router.post("/tokens/{tid}/revoke")
def token_revoke(request: Request, tid: int, db: Session = Depends(get_db)):
    t = db.get(ClientToken, tid) or _404()
    if not _me(request).is_admin and t.user_id != _me(request).id:
        _404()
    t.revoked = True
    audit(db, request, _me(request), "token_revoke", f"user={t.user.username} device={t.rd_id}")
    db.commit()
    back = request.query_params.get("back", "") if _me(request).is_admin else "/admin/account"
    return redirect((back if back.startswith("/admin/") else "/admin/tokens") + "?m=revoked")


# ---------------------------------------------------------------- audit

AUDITS = {
    "conn": (AuditConn, "Connections", [("created_at", "Started"), ("rd_id", "Device"), ("action", "Status"),
                                        ("peer_id", "From ID"), ("peer_name", "From name"), ("ip", "IP"),
                                        ("conn_type", "Type"), ("auth", "Access"), ("closed_at", "Ended"),
                                        ("note", "Note")]),
    "file": (AuditFile, "File transfers", [("created_at", "Date"), ("rd_id", "Device"), ("peer_id", "From ID"),
                                           ("direction", "Direction"), ("path", "Path"), ("info", "Details")]),
    "alarm": (AuditAlarm, "Alarms", [("created_at", "Date"), ("rd_id", "Device"),
                                     ("alarm_type", "Type"), ("info", "Details")]),
}


@router.get("/audit/{kind}")
def audit_list(request: Request, kind: str, q: str = "", db: Session = Depends(get_db)):
    if kind not in AUDITS:
        _404()
    model, title, cols = AUDITS[kind]
    p = _page(request)
    stmt = select(model)
    me = _me(request)
    if not me.is_admin:
        stmt = _conn_filter(stmt, model, visible_rd_ids(db, me))
    if q:
        stmt = stmt.where(model.rd_id.like(f"%{q}%"))
    rows = db.scalars(stmt.order_by(model.id.desc()).offset((p - 1) * PAGE).limit(PAGE + 1)).all()
    return render(request, "audit.html", {"rows": rows[:PAGE], "more": len(rows) > PAGE, "p": p,
                                          "title": title, "cols": cols, "kind": kind, "q": q})


@router.get("/log")
def admin_log(request: Request, db: Session = Depends(get_db)):
    p = _page(request)
    me = _me(request)
    logs_q, att_q = select(AdminLog), select(LoginAttempt)
    if not me.is_admin:  # only their own actions and the attempts made with their own username
        logs_q, att_q = logs_q.where(AdminLog.user_id == me.id), att_q.where(LoginAttempt.username == me.username)
    logs = db.scalars(logs_q.order_by(AdminLog.id.desc()).offset((p - 1) * PAGE).limit(PAGE)).all()
    attempts = db.scalars(att_q.order_by(LoginAttempt.id.desc()).limit(100)).all()
    return render(request, "log.html", {"logs": logs, "attempts": attempts, "p": p})


# ---------------------------------------------------------------- client / account

@router.get("/client", dependencies=ADMIN)
def client_page(request: Request, db: Session = Depends(get_db)):
    s = get_settings()
    return render(request, "client.html", {
        "public_link": client_config.public_url(),
        "download_enabled": client_config.download_enabled(db),
        "otp": client_config.current_otp(db),
        "cfg": client_config.server_config(), "config_string": client_config.config_string(),
        "key_ok": bool(s.read_public_key()),
    })


@router.get("/client/" + client_config.ZIP_NAME, dependencies=ADMIN)
def client_zip(request: Request, db: Session = Depends(get_db)):
    audit(db, request, _me(request), "download_installer")
    db.commit()
    return Response(client_config.installer_zip(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{client_config.ZIP_NAME}"'})


@router.post("/client/download", dependencies=ADMIN)
def client_download_toggle(request: Request, enable: str = Form(""), db: Session = Depends(get_db)):
    client_config.set_download_enabled(db, bool(enable))
    audit(db, request, _me(request), "download_enabled" if enable else "download_disabled")
    db.commit()
    return redirect("/admin/client?m=" + ("dl_on" if enable else "dl_off"))


@router.get("/password-change")
def password_change_form(request: Request):
    if not _me(request).must_change_password:
        return redirect("/admin/")
    return render(request, "password_change.html")


@router.post("/password-change")
def password_change(request: Request, password: str = Form(..., max_length=256),
                    password2: str = Form(..., max_length=256), db: Session = Depends(get_db)):
    me = db.get(User, _me(request).id)
    if not me.must_change_password:
        return redirect("/admin/")
    err = password_problem(password, me.username)
    if not err and password != password2:
        err = "The two passwords don't match."
    if not err and verify_password(me, password):
        err = "The new password has to be different from the current one."
    if err:
        return render(request, "password_change.html", {"error": err}, 400)
    me.password_hash = hash_password(password)
    me.password_changed_at = utcnow()
    me.must_change_password = False
    _revoke_all(db, me.id)
    db.query(AdminSession).filter(AdminSession.user_id == me.id,
                                  AdminSession.id != request.state.admin.id).delete()
    audit(db, request, me, "first_password")
    db.commit()
    return redirect("/admin/?m=pwd")


@router.get("/account")
def account(request: Request, db: Session = Depends(get_db)):
    return render(request, "account.html", _account_ctx(request, db))


def _account_ctx(request: Request, db: Session, **extra) -> dict:
    me = _me(request)
    tokens = db.scalars(select(ClientToken).where(ClientToken.user_id == me.id, ClientToken.revoked.is_(False),
                                                  ClientToken.expires_at > utcnow())
                        .order_by(ClientToken.last_used_at.desc())).all()
    return {"tokens": tokens, **extra}


@router.post("/account/email")
def account_email(request: Request, bg: BackgroundTasks, email: str = Form("", max_length=255),
                  current: str = Form("", max_length=256), db: Session = Depends(get_db)):
    me = db.get(User, _me(request).id)
    if not verify_password(me, current):
        return render(request, "account.html", _account_ctx(request, db, error="The current password is wrong."), 400)
    email = normalize_email(email)
    err = accounts.email_problem(db, email, exclude_uid=me.id)
    if err:
        return render(request, "account.html", _account_ctx(request, db, error=err), 400)
    if not accounts.set_email(me, email) and me.email_verified_at:
        db.commit()
        return redirect("/admin/account?m=saved")
    if not get_settings().mail_configured:
        db.commit()
        return redirect("/admin/account?m=nomail")
    db.flush()
    mail = accounts.verification_mail(db, me, client_ip(request))
    if mail:
        bg.add_task(send_quietly, *mail)
    audit(db, request, me, "own_email", email)
    db.commit()
    return redirect("/admin/account?m=" + ("verify_sent" if mail else "verify_limit"))


@router.post("/account/language")
def account_language(request: Request, language: str = Form("", max_length=8), db: Session = Depends(get_db)):
    me = db.get(User, _me(request).id)
    me.language = language if i18n.valid(language) else ""
    db.commit()
    resp = redirect("/admin/account?m=lang")
    if me.language:
        s = get_settings()
        resp.set_cookie(i18n.COOKIE, me.language, max_age=365 * 86400, path="/", secure=s.cookie_secure,
                        httponly=True, samesite="lax")
    else:
        resp.delete_cookie(i18n.COOKIE, path="/")
    return resp


@router.post("/account/password")
def account_password(request: Request, current: str = Form(..., max_length=256),
                     password: str = Form(..., max_length=256), code: str = Form("", max_length=12),
                     db: Session = Depends(get_db)):
    me = db.get(User, _me(request).id)
    step = check_totp(me.totp_secret or "", code, me.totp_last_step)
    if not verify_password(me, current) or step is None:
        return render(request, "account.html", _account_ctx(request, db, error="The current password or the 2FA code is wrong."), 400)
    err = password_problem(password, me.username)
    if err:
        return render(request, "account.html", _account_ctx(request, db, error=err), 400)
    me.password_hash = hash_password(password)
    me.password_changed_at = utcnow()
    me.totp_last_step = step
    _revoke_all(db, me.id)
    # closes all other admin sessions
    db.query(AdminSession).filter(AdminSession.user_id == me.id,
                                  AdminSession.id != request.state.admin.id).delete()
    audit(db, request, me, "own_password")
    db.commit()
    return redirect("/admin/account?m=pwd")


# ---------------------------------------------------------------- helper

def _404():
    raise HTTPException(404, "Not found")


def _groups(db: Session):
    return db.scalars(select(Group).order_by(Group.name)).all()


def _opt_fk(db: Session, model, raw: str):
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return None
    return v if db.get(model, v) else None


def _username_problem(db: Session, username: str) -> str | None:
    import re
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", username):
        return "That username isn't valid: use lowercase letters, numbers, dots and dashes (2-64 characters)."
    if db.scalar(select(User).where(User.username == username)):
        return "That username is already taken."
    return None


def _revoke_all(db: Session, uid: int) -> None:
    db.query(ClientToken).filter(ClientToken.user_id == uid).update({"revoked": True})

