"""Admin panel pages (all require a full session + CSRF on POSTs)."""
from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Request
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from . import accounts, addressbook, admin_notify, events, groups as grp, i18n, notify_rules, validate as v
from .mailer import normalize_email
from .config import get_settings
from .db import get_db, utcnow
from .models import (
    AbBook, AbPeer, AdminLog, AdminSession, AuditAlarm, AuditConn, AuditFile, ClientToken,
    Device, Group, GroupInclude, LoginAttempt, User, UserGroup, UserNotifyOptout,
)
from .i18n import Text, UserError
from .security import check_totp, hash_password, password_problem, verify_password
from .visibility import can_see_device, visible_devices_stmt, visible_ids_stmt
from .web import audit, check_csrf, client_ip, current_user as _me, redirect, render, require_admin, set_lang_cookie

router = APIRouter(prefix="/admin", dependencies=[Depends(check_csrf)])
ADMIN = [Depends(require_admin)]   # Administrator level only

PAGE = 50


def _page(request: Request) -> int:
    """The page number of a list; anything that isn't a plain page number is page 1."""
    return v.plain_int(request.query_params.get("p", "1"), 1, 100_000) or 1


def _online_cutoff():
    return utcnow() - timedelta(seconds=get_settings().online_seconds)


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
    conns = _conn_filter(select(AuditConn), AuditConn, visible_ids_stmt(me))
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


def _conn_filter(stmt, model, ids):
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
def devices(request: Request, q: v.Search = "", g: str = "", db: Session = Depends(get_db)):
    me = _me(request)
    stmt = visible_devices_stmt(me)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Device.rd_id.like(like), Device.hostname.like(like),
                              Device.alias.like(like), Device.os_username.like(like), Device.note.like(like)))
    if g == "personal":
        stmt = stmt.where(Device.group_id.is_(None), Device.user_id.is_not(None))
    elif g == "unassigned":
        stmt = stmt.where(Device.group_id.is_(None), Device.user_id.is_(None))
    elif _filter_id(g):
        stmt = stmt.where(Device.group_id == int(g))
    else:
        g = ""
    rows = db.scalars(stmt.order_by(Device.last_seen.desc().nulls_last(), Device.rd_id)).all()
    names = dict(db.execute(select(Group.id, Group.name)).all())
    by_group: dict[int, list] = {}
    personal, unassigned = [], []
    for d in rows:
        if d.group_id is not None:
            by_group.setdefault(d.group_id, []).append(d)
        else:
            (personal if d.user_id is not None else unassigned).append(d)
    # groups in alphabetical order, then the personal devices, then the unassigned ones
    sections = [{"kind": "group", "id": gid, "title": names.get(gid, ""), "rows": devs}
                for gid, devs in sorted(by_group.items(), key=lambda kv: names.get(kv[0], "").lower())]
    if personal:
        sections.append({"kind": "personal", "title": Text("Personal devices"), "rows": personal})
    if unassigned:
        sections.append({"kind": "unassigned", "title": Text(grp.UNASSIGNED_LABEL), "rows": unassigned})
    if me.is_admin:
        filter_groups = _groups(db)
    else:
        seen = visible_devices_stmt(me).with_only_columns(Device.group_id).where(Device.group_id.is_not(None))
        filter_groups = db.scalars(select(Group).where(Group.id.in_(seen)).order_by(Group.name)).all()
    return render(request, "devices.html", {"sections": sections, "q": q, "g": g, "filter_groups": filter_groups,
                                            "cutoff": _online_cutoff()})


@router.get("/devices/{dev_id}")
def device_detail(request: Request, dev_id: v.Id, db: Session = Depends(get_db)):
    dev = _visible_device(request, db, dev_id)
    try:
        sysinfo = json.dumps(json.loads(dev.sysinfo_json or "{}"), indent=2, ensure_ascii=False)
    except ValueError:
        sysinfo = dev.sysinfo_json
    conns = db.scalars(select(AuditConn).where(AuditConn.rd_id == dev.rd_id)
                       .order_by(AuditConn.id.desc()).limit(20)).all()
    return _device_page(request, db, dev, sysinfo, conns)


def _device_page(request: Request, db: Session, dev: Device, sysinfo=None, conns=None, status: int = 200, error=None):
    if sysinfo is None:
        try:
            sysinfo = json.dumps(json.loads(dev.sysinfo_json or "{}"), indent=2, ensure_ascii=False)
        except ValueError:
            sysinfo = dev.sysinfo_json
    if conns is None:
        conns = db.scalars(select(AuditConn).where(AuditConn.rd_id == dev.rd_id)
                           .order_by(AuditConn.id.desc()).limit(20)).all()
    admin = _me(request).is_admin   # only administrators assign devices to users and groups
    owner_group = grp.primary_group(db, dev.user) if dev.user and not dev.group_id else None
    return render(request, "device.html", {
        "dev": dev, "owner_group": owner_group, "sysinfo": sysinfo, "conns": conns, "cutoff": _online_cutoff(),
        "users": db.scalars(select(User).order_by(User.username)).all() if admin else [],
        "groups": _groups(db) if admin else [], "error": error,
    }, status)


@router.post("/devices/{dev_id}")
def device_save(request: Request, dev_id: v.Id, alias: v.Line[128] = "", note: v.Line[255] = "",
                user_id: v.Line[10] = "", group_id: v.Line[10] = "", db: Session = Depends(get_db)):
    dev = _visible_device(request, db, dev_id)
    new_user = new_group = None
    if _me(request).is_admin:  # assignment to user/group: admins only
        new_user, new_group = _one_id(db, User, user_id), _one_id(db, Group, group_id)
        if new_user is False or new_group is False:
            return _device_page(request, db, dev, status=400,
                                error=Text("The selected user or group doesn't exist."))
    dev.alias, dev.note = alias.strip(), note.strip()
    if _me(request).is_admin:
        old_group, old_user = dev.group_id, dev.user_id
        dev.user_id, dev.group_id = new_user, new_group
        db.flush()
        db.refresh(dev)
        new_group_set = dev.group_id is not None and dev.group_id != old_group
        first_owner = old_user is None and dev.user_id is not None
        if new_group_set or first_owner:
            events.emit("device.assigned", db, rd_id=dev.rd_id, hostname=dev.hostname,
                        group=dev.group.name if dev.group else "", user=dev.user.username if dev.user else "")
    detail = f"{dev.rd_id} alias={dev.alias!r}"
    if _me(request).is_admin:
        detail += f" user={dev.user.username if dev.user else '-'} group={dev.group.name if dev.group else '-'}"
    audit(db, request, _me(request), "device_edit", detail)
    db.commit()
    return redirect(f"/admin/devices/{dev_id}?m=saved")


@router.post("/devices/{dev_id}/disconnect")
def device_disconnect(request: Request, dev_id: v.Id, db: Session = Depends(get_db)):
    dev = _visible_device(request, db, dev_id)
    dev.pending_disconnect = dev.active_conns or "[]"
    audit(db, request, _me(request), "device_disconnect", f"{dev.rd_id} conns={dev.active_conns}")
    db.commit()
    return redirect(f"/admin/devices/{dev_id}?m=disconnect")


@router.post("/devices/{dev_id}/delete", dependencies=ADMIN)
def device_delete(request: Request, dev_id: v.Id, db: Session = Depends(get_db)):
    dev = db.get(Device, dev_id) or _404()
    audit(db, request, _me(request), "device_delete", dev.rd_id)
    db.delete(dev)
    db.commit()
    return redirect("/admin/devices?m=deleted")


# ---------------------------------------------------------------- users

@router.get("/users", dependencies=ADMIN)
def users(request: Request, g: str = "", db: Session = Depends(get_db)):
    rows = db.scalars(select(User).order_by(User.username)).all()
    g = g if g == "unassigned" or _filter_id(g) else ""
    names = dict(db.execute(select(Group.id, Group.name)).all())
    member_of: dict[int, list[int]] = {}
    for uid, gid in db.execute(select(UserGroup.user_id, UserGroup.group_id)):
        member_of.setdefault(uid, []).append(gid)
    by_group: dict[int, list] = {}
    unassigned = []
    for u in rows:
        mine = sorted(member_of.get(u.id, []), key=lambda i: names.get(i, "").lower())
        key = u.primary_group_id if u.primary_group_id in mine else (mine[0] if mine else None)
        if g == "unassigned":
            ok = key is None
        else:
            ok = not _filter_id(g) or key == int(g)
        if not ok:
            continue
        (by_group.setdefault(key, []) if key is not None else unassigned).append(u)
    sections = [{"kind": "group", "id": gid, "title": names.get(gid, ""), "rows": us}
                for gid, us in sorted(by_group.items(), key=lambda kv: names.get(kv[0], "").lower())]
    if unassigned:
        sections.append({"kind": "unassigned", "title": Text(grp.UNASSIGNED_LABEL), "rows": unassigned})
    group_names = {uid: [names.get(i, "") for i in sorted(ids, key=lambda i: names.get(i, "").lower())]
                   for uid, ids in member_of.items()}
    locks = {u.id: _lock_until(u) for u in rows}
    return render(request, "users.html", {"sections": sections, "g": g, "filter_groups": _groups(db),
                                          "group_names": group_names, "locks": locks})


def _lock_until(u: User):
    """The latest end of an active lock (panel or client), or None."""
    now = utcnow()
    ends = [t for t in (u.locked_until, u.client_locked_until) if t and t > now]
    return max(ends) if ends else None


def _user_form(request: Request, db: Session, u: User | None, status: int = 200, **ctx):
    """The user form: the groups are checkboxes, plus the menu of the primary group."""
    if "sel" not in ctx:
        ctx["sel"] = grp.direct_group_ids(db, u) if u else set()
        ctx["primary"] = u.primary_group_id if u else None
    if u:
        now = utcnow()
        panel = bool(u.locked_until and u.locked_until > now)
        client = bool(u.client_locked_until and u.client_locked_until > now)
        ctx["lock"] = {"until": _lock_until(u), "panel": panel, "client": client} if panel or client else None
    return render(request, "user_form.html", {"u": u, "groups": _groups(db), **ctx}, status)


def _group_choice(db: Session, raw: list[str], primary: str):
    """The groups and the primary group submitted by the user form: ids checked against the database.
    Returns (ids, primary id or None, error or None)."""
    ids = _ids(db, Group, raw)
    if ids is None:
        return set(), None, Text("One of the selected groups does not exist")
    pid = v.plain_id(primary) if primary else None
    if primary and pid is None:
        return set(), None, Text("One of the selected groups does not exist")
    return ids, (pid if pid in ids else None), None


def _language_problem(language: str):
    return None if language == "" or i18n.valid(language) else Text("Pick a language from the list.")


@router.get("/users/new", dependencies=ADMIN)
def user_new(request: Request, db: Session = Depends(get_db)):
    return _user_form(request, db, None)


@router.post("/users/new", dependencies=ADMIN)
def user_create(request: Request, bg: BackgroundTasks, username: v.Line[64], password: str = Form(..., max_length=256),
                display_name: v.Line[128] = "", email: v.Line[255] = "", note: v.Line[255] = "",
                groups: list[str] = Form([]), primary_group_id: v.Line[10] = "", is_admin: str = Form(""),
                must_change: str = Form(""), language: v.Line[8] = "", db: Session = Depends(get_db)):
    username = username.strip().lower()
    email = normalize_email(email)
    group_ids, primary, group_err = _group_choice(db, groups, primary_group_id)
    err = (accounts.username_problem(db, username, admin=bool(is_admin)) or accounts.email_problem(db, email)
           or password_problem(password, username) or group_err or _language_problem(language))
    if err:
        return _user_form(request, db, None, 400, error=err, sel=group_ids, primary=primary,
                          form={"username": username, "display_name": display_name,
                                "email": email, "note": note, "language": language if i18n.valid(language) else ""})
    u = User(username=username, display_name=display_name.strip(), email=email, note=note.strip(),
             password_hash=hash_password(password), is_admin=bool(is_admin), must_change_password=bool(must_change),
             language=language)
    db.add(u)
    db.flush()
    grp.set_user_groups(db, u, group_ids, primary)
    mail = accounts.queue_verification(db, bg, u, client_ip(request))
    audit(db, request, _me(request), "user_create", f"{username} admin={bool(is_admin)} email={email}")
    if u.is_admin:
        events.emit("security.new_admin", db, username=u.username, by=_me(request).username)
    db.commit()
    return redirect(f"/admin/users/{u.id}?m=" + ("verify_sent" if mail else "created_nomail"))


@router.get("/users/{uid}", dependencies=ADMIN)
def user_edit(request: Request, uid: v.Id, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    tokens = db.scalars(select(ClientToken).where(ClientToken.user_id == uid)
                        .order_by(ClientToken.id.desc()).limit(50)).all()
    book = db.scalar(select(AbBook).where(AbBook.personal.is_(True), AbBook.owner_id == uid))
    ab_count = db.scalar(select(func.count()).select_from(AbPeer).where(AbPeer.book_id == book.id)) if book else 0
    return _user_form(request, db, u, tokens=tokens, ab_count=ab_count)


@router.post("/users/{uid}", dependencies=ADMIN)
def user_save(request: Request, bg: BackgroundTasks, uid: v.Id, display_name: v.Line[128] = "",
              email: v.Line[255] = "", note: v.Line[255] = "",
              groups: list[str] = Form([]), primary_group_id: v.Line[10] = "", is_admin: str = Form(""),
              active: str = Form(""), notify_all: str = Form(""),
              language: v.Line[8] = "", db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    me = _me(request)
    if u.id == me.id and (not is_admin or not active):
        return _user_form(request, db, u, 400,
                          error="You can't remove your own administrator rights or deactivate yourself.")
    group_ids, primary, group_err = _group_choice(db, groups, primary_group_id)
    if group_err or _language_problem(language):
        return _user_form(request, db, u, 400, error=group_err or _language_problem(language))
    email = normalize_email(email)
    if email or not u.verification_exempt:
        err = accounts.email_problem(db, email, exclude_uid=u.id)
        if err:
            return _user_form(request, db, u, 400, error=err)
    mail = None
    if accounts.set_email(u, email):
        db.flush()
        mail = accounts.queue_verification(db, bg, u, client_ip(request))
    u.display_name, u.note = display_name.strip(), note.strip()
    u.language = language
    grp.set_user_groups(db, u, group_ids, primary)
    was_active, was_admin = u.active, u.is_admin
    u.is_admin, u.active = bool(is_admin), bool(active)
    u.notify_all = bool(notify_all) and u.is_admin   # "everything" is for administrators only
    if (was_active and not u.active) or was_admin != u.is_admin:
        db.query(AdminSession).filter(AdminSession.user_id == u.id).delete()
    if was_active and not u.active:
        accounts.revoke_client_tokens(db, u.id)
    audit(db, request, me, "user_edit", f"{u.username} admin={u.is_admin} active={u.active}")
    if u.is_admin and not was_admin:
        events.emit("security.new_admin", db, username=u.username, by=me.username)
    db.commit()
    return redirect(f"/admin/users/{uid}?m=" + ("verify_sent" if mail else "saved"))


@router.post("/users/{uid}/send-verification", dependencies=ADMIN)
def user_send_verification(request: Request, bg: BackgroundTasks, uid: v.Id, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    if not get_settings().mail_configured:
        return redirect(f"/admin/users/{uid}?m=nomail")
    mail = accounts.queue_verification(db, bg, u, client_ip(request))
    if not mail:
        return redirect(f"/admin/users/{uid}?m=verify_limit")
    audit(db, request, _me(request), "user_send_verification", f"{u.username} -> {mail[0]}")
    db.commit()
    return redirect(f"/admin/users/{uid}?m=verify_sent")


@router.post("/users/{uid}/password", dependencies=ADMIN)
def user_password(request: Request, uid: v.Id, password: str = Form(..., max_length=256),
                  must_change: str = Form(""), db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    err = password_problem(password, u.username)
    if err:
        return _user_form(request, db, u, 400, error=err)
    is_me = u.id == _me(request).id
    accounts.set_password(db, u, password, keep_session_id=request.state.admin.id if is_me else None,
                          unlock_user=True)
    u.must_change_password = bool(must_change) and not is_me
    audit(db, request, _me(request), "user_password", u.username)
    db.commit()
    return redirect(f"/admin/users/{uid}?m=pwd")


@router.post("/users/{uid}/reset-2fa", dependencies=ADMIN)
def user_reset_2fa(request: Request, uid: v.Id, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    u.totp_secret, u.totp_enabled, u.totp_last_step = None, False, 0
    db.query(AdminSession).filter(AdminSession.user_id == u.id).delete()
    audit(db, request, _me(request), "user_reset_2fa", u.username)
    db.commit()
    if u.id == _me(request).id:
        return redirect("/admin/login")
    return redirect(f"/admin/users/{uid}?m=totp_reset")


@router.post("/users/{uid}/unlock", dependencies=ADMIN)
def user_unlock(request: Request, uid: v.Id, db: Session = Depends(get_db)):
    u = db.get(User, uid) or _404()
    accounts.unlock(u)
    audit(db, request, _me(request), "user_unlock", u.username)
    db.commit()
    return redirect(f"/admin/users/{uid}?m=unlocked")


@router.post("/users/{uid}/delete", dependencies=ADMIN)
def user_delete(request: Request, uid: v.Id, db: Session = Depends(get_db)):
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
    rows = db.scalars(select(Group).order_by(Group.name)).all()
    names = {g.id: g.name for g in rows}
    members = dict(db.execute(select(UserGroup.group_id, func.count()).group_by(UserGroup.group_id)).all())
    includes: dict[int, list[str]] = {}
    included_in: dict[int, list[str]] = {}
    for gid, inc in db.execute(select(GroupInclude.group_id, GroupInclude.included_group_id)):
        includes.setdefault(gid, []).append(names.get(inc, ""))
        included_in.setdefault(inc, []).append(names.get(gid, ""))
    info = {g.id: {"members": members.get(g.id, 0), "includes": sorted(includes.get(g.id, [])),
                   "included_in": sorted(included_in.get(g.id, []))} for g in rows}
    return render(request, "groups.html", {"rows": rows, "info": info})


def _group_page(request: Request, db: Session, g: Group, status: int = 200, error=None):
    users = db.scalars(select(User).order_by(User.username)).all()
    return render(request, "group.html", {
        "g": g, "users": users, "members": set(db.scalars(select(UserGroup.user_id).where(UserGroup.group_id == g.id))),
        "others": [o for o in _groups(db) if o.id != g.id], "included": grp.included_ids(db, g.id),
        "included_in": [o for o in _groups(db) if o.id in grp.including_ids(db, g.id)], "error": error,
        **admin_notify.group_context(db, g)}, status)


@router.get("/groups/{gid}", dependencies=ADMIN)
def group_page(request: Request, gid: v.Id, db: Session = Depends(get_db)):
    return _group_page(request, db, db.get(Group, gid) or _404())


@router.post("/groups/{gid}/members", dependencies=ADMIN)
def group_members(request: Request, gid: v.Id, users: list[str] = Form([]), db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    ids = _ids(db, User, users)
    if ids is None:
        return _group_page(request, db, g, 400, Text("One of the selected users does not exist"))
    grp.set_group_members(db, g, ids)
    audit(db, request, _me(request), "group_members",
          f"{g.name}: " + ", ".join(db.scalars(select(User.username).where(User.id.in_(ids)).order_by(User.username))))
    db.commit()
    return redirect(f"/admin/groups/{gid}?m=saved")


@router.post("/groups/{gid}/includes", dependencies=ADMIN)
def group_includes(request: Request, gid: v.Id, included: list[str] = Form([]), db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    ids = _ids(db, Group, included)
    if ids is None:
        return _group_page(request, db, g, 400, Text("One of the selected groups does not exist"))
    try:
        grp.set_included(db, g, ids)
    except UserError as e:
        db.rollback()
        return _group_page(request, db, g, 400, e)
    audit(db, request, _me(request), "group_includes",
          f"{g.name}: " + ", ".join(db.scalars(select(Group.name).where(Group.id.in_(ids)).order_by(Group.name))))
    db.commit()
    return redirect(f"/admin/groups/{gid}?m=saved")


@router.post("/groups/{gid}/options", dependencies=ADMIN)
def group_options(request: Request, gid: v.Id, share_member_devices: str = Form(""),
                  sees_unassigned: str = Form(""), db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    g.share_member_devices, g.sees_unassigned = bool(share_member_devices), bool(sees_unassigned)
    audit(db, request, _me(request), "group_options",
          f"{g.name}: share_member_devices={g.share_member_devices} sees_unassigned={g.sees_unassigned}")
    db.commit()
    return redirect(f"/admin/groups/{gid}?m=saved")


@router.post("/groups/new", dependencies=ADMIN)
def group_create(request: Request, name: v.Line[64], note: v.Line[255] = "", db: Session = Depends(get_db)):
    name = name.strip()
    if not name or db.scalar(select(Group).where(Group.name == name)):
        return redirect("/admin/groups")
    db.add(Group(name=name, note=note.strip()))
    audit(db, request, _me(request), "group_create", name)
    db.commit()
    return redirect("/admin/groups?m=created")


@router.post("/groups/{gid}", dependencies=ADMIN)
def group_save(request: Request, gid: v.Id, name: v.Line[64], note: v.Line[255] = "", back: v.Line[10] = "",
               db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    name = name.strip()
    clash = db.scalar(select(Group).where(Group.name == name, Group.id != gid))
    if name and not clash:
        g.name = name
    g.note = note.strip()
    audit(db, request, _me(request), "group_edit", g.name)
    db.commit()
    # the group's own page sends back=group; the list edits in place
    return redirect(f"/admin/groups/{gid}?m=saved" if back == "group" else "/admin/groups?m=saved")


@router.post("/groups/{gid}/delete", dependencies=ADMIN)
def group_delete(request: Request, gid: v.Id, db: Session = Depends(get_db)):
    g = db.get(Group, gid) or _404()
    audit(db, request, _me(request), "group_delete", g.name)
    grp.delete_group(db, g)   # members that lose their primary group get another one
    db.commit()
    return redirect("/admin/groups?m=deleted")


# ---------------------------------------------------------------- client tokens

@router.get("/tokens", dependencies=ADMIN)
def tokens(request: Request, db: Session = Depends(get_db)):
    rows = db.scalars(select(ClientToken).where(ClientToken.revoked.is_(False), ClientToken.expires_at > utcnow())
                      .order_by(ClientToken.last_used_at.desc())).all()
    return render(request, "tokens.html", {"rows": rows})


@router.post("/tokens/{tid}/revoke")
def token_revoke(request: Request, tid: v.Id, db: Session = Depends(get_db)):
    t = db.get(ClientToken, tid) or _404()
    if not _me(request).is_admin and t.user_id != _me(request).id:
        _404()
    t.revoked = True
    audit(db, request, _me(request), "token_revoke", f"user={t.user.username} device={t.rd_id}")
    db.commit()
    back = v.local_path(request.query_params.get("back", ""), "") if _me(request).is_admin else "/admin/account"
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
def audit_list(request: Request, kind: str, q: v.Search = "", db: Session = Depends(get_db)):
    if kind not in AUDITS:
        _404()
    model, title, cols = AUDITS[kind]
    p = _page(request)
    stmt = select(model)
    me = _me(request)
    if not me.is_admin:
        stmt = _conn_filter(stmt, model, visible_ids_stmt(me))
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
    logs = db.scalars(logs_q.order_by(AdminLog.id.desc()).offset((p - 1) * PAGE).limit(PAGE + 1)).all()
    attempts = db.scalars(att_q.order_by(LoginAttempt.id.desc()).limit(100)).all()
    return render(request, "log.html", {"logs": logs[:PAGE], "more": len(logs) > PAGE, "attempts": attempts, "p": p})


# ---------------------------------------------------------------- client / account

@router.get("/password-change")
def password_change_form(request: Request):
    if not _me(request).must_change_password:
        return redirect("/admin/")
    return render(request, "password_change.html")


@router.post("/password-change")
def password_change(request: Request, password: str = Form(..., max_length=256),
                    password2: str = Form(..., max_length=256), db: Session = Depends(get_db)):
    me = _me(request)
    if not me.must_change_password:
        return redirect("/admin/")
    err = password_problem(password, me.username)
    if not err and password != password2:
        err = "The two passwords don't match."
    if not err and verify_password(me, password):
        err = "The new password has to be different from the current one."
    if err:
        return render(request, "password_change.html", {"error": err}, 400)
    accounts.set_password(db, me, password, keep_session_id=request.state.admin.id)
    me.must_change_password = False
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
    notify_all = bool(me.is_admin and me.notify_all)
    sources = [] if notify_all else notify_rules.user_email_sources(db, me)
    return {"tokens": tokens, "notify_blocks": _notify_blocks(sources), "notify_all": notify_all, "events_catalog": events.CATALOG,
            "mail_ok": get_settings().mail_configured, **extra}


def _notify_blocks(sources) -> list[dict]:
    """The sources grouped for the profile: one block per sending group, one part per client."""
    blocks: dict = {}
    for s in sources:
        block = blocks.setdefault(s.via_group_id, {"name": s.via_name, "parts": {}})
        # device events with no target are about personal or unassigned devices: a part of their own,
        # after the events that aren't about a particular device
        personal = s.target_group_id is None and events.CATALOG[s.event].subject == "device"
        key = "personal" if personal else s.target_group_id
        block["parts"].setdefault(key, {"name": s.target_name, "personal": personal, "rows": []})["rows"].append(s)
    out = []
    for b in blocks.values():
        parts = b["parts"]
        first = [parts[k] for k in (None, "personal") if k in parts]
        out.append({"name": b["name"], "parts": first + [p for k, p in parts.items() if k not in (None, "personal")]})
    return out


@router.post("/account/notifications")
async def account_notifications(request: Request, db: Session = Depends(get_db)):
    me = _me(request)
    if get_settings().mail_configured and not (me.is_admin and me.notify_all):
        form = await request.form()
        for s in notify_rules.user_email_sources(db, me):
            if s.forced:
                continue
            db.execute(delete(UserNotifyOptout).where(
                UserNotifyOptout.user_id == me.id, UserNotifyOptout.event == s.event,
                UserNotifyOptout.via_group_id.is_(None) if s.via_group_id is None else UserNotifyOptout.via_group_id == s.via_group_id,
                UserNotifyOptout.target_group_id.is_(None) if s.target_group_id is None else UserNotifyOptout.target_group_id == s.target_group_id))
            if not form.get(f"o.{s.via_group_id or 0}.{s.target_group_id or 0}.{s.event}"):
                db.add(UserNotifyOptout(user_id=me.id, via_group_id=s.via_group_id,
                                        target_group_id=s.target_group_id, event=s.event))
        db.commit()
        return redirect("/admin/account?m=saved")
    return redirect("/admin/account")   # nothing to save: email isn't set up, or they get everything


@router.post("/account/email")
def account_email(request: Request, bg: BackgroundTasks, email: v.Line[255] = "",
                  current: str = Form("", max_length=256), db: Session = Depends(get_db)):
    me = _me(request)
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
    mail = accounts.queue_verification(db, bg, me, client_ip(request))
    audit(db, request, me, "own_email", email)
    db.commit()
    return redirect("/admin/account?m=" + ("verify_sent" if mail else "verify_limit"))


@router.post("/account/language")
def account_language(request: Request, language: v.Line[8] = "", db: Session = Depends(get_db)):
    me = _me(request)
    if _language_problem(language):
        raise v.Invalid(_language_problem(language))
    me.language = language
    db.commit()
    return set_lang_cookie(redirect("/admin/account?m=lang"), me.language)


@router.post("/account/password")
def account_password(request: Request, current: str = Form(..., max_length=256),
                     password: str = Form(..., max_length=256), code: str = Form("", max_length=12),
                     db: Session = Depends(get_db)):
    me = _me(request)
    step = check_totp(me.totp_secret or "", code, me.totp_last_step)
    if not verify_password(me, current) or step is None:
        return render(request, "account.html", _account_ctx(request, db, error="The current password or the 2FA code is wrong."), 400)
    err = password_problem(password, me.username)
    if err:
        return render(request, "account.html", _account_ctx(request, db, error=err), 400)
    accounts.set_password(db, me, password, keep_session_id=request.state.admin.id)
    me.totp_last_step = step
    audit(db, request, me, "own_password")
    db.commit()
    return redirect("/admin/account?m=pwd")


# ---------------------------------------------------------------- helper

def _404():
    raise HTTPException(404, "Not found")


def _groups(db: Session):
    return db.scalars(select(Group).order_by(Group.name)).all()


def _ids(db: Session, model, raw: list[str]) -> set[int] | None:
    """The submitted ids as a set, or None when one is not a number or not a row of `model`."""
    ids = v.ids(raw)   # None: not a plain id (or too big for SQLite)
    if ids is None:
        return None
    if ids and db.scalar(select(func.count()).select_from(model).where(model.id.in_(ids))) != len(ids):
        return None
    return ids


def _one_id(db: Session, model, raw: str):
    """One submitted id: None when empty, False when it is not a row of `model`, else the id."""
    if not raw:
        return None
    ids = _ids(db, model, [raw])
    return next(iter(ids)) if ids else False


def _filter_id(g: str) -> str:
    """A list filter that is a plain id (ASCII digits, a size SQLite accepts), else ''."""
    return g if v.plain_id(g) is not None else ""
