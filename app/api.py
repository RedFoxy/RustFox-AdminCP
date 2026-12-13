"""API compatible with the RustDesk 1.5.x client (see docs/rustdesk-api-protocol.md)."""
from __future__ import annotations

import functools
import json
import logging
import math
import re
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from . import accounts, i18n, validate
from .groups import UNASSIGNED_LABEL, direct_groups_stmt, effective_groups_stmt
from .i18n import N_
from . import addressbook as ab
from .config import get_settings
from .db import get_db, utcnow
from .models import (
    AbPeer, AuditAlarm, AuditNonce, AuditConn, AuditFile, ClientToken, Device, Group,
    PendingClientLogin, User, UserGroup,
)
from . import events, ipguard
from .security import (
    check_totp, ip_key, maybe_rehash, new_token, record_attempt, register_failure,
    register_success, token_hash, user_locked, verify_password,
)
from .visibility import can_see_rd_id, visible_devices_stmt
from .web import client_ip

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api")

MAX_BODY = 512 * 1024           # no legitimate client request comes close
MAX_AB_BYTES = 1024 * 1024
MAX_DEVICES = 2000              # anti-spam cap for registrations from unauthenticated endpoints
MAX_NEW_DEVICES_PER_IP_HOUR = 10
MAX_AUDIT_PER_DEVICE_HOUR = 300   # files + alarms + connections; anything beyond is discarded
PENDING_LOGIN_TTL = timedelta(minutes=5)

PRIMARY_AUTH = {1: N_("accepted"), 2: N_("temporary password"), 3: N_("permanent password"), 4: N_("switch sides")}
TWO_FACTOR = {1: "TOTP", 2: N_("trusted device")}
CONN_ACTIONS = (N_("new"), N_("authorized"), N_("closed"), N_("rejected/cancelled"))  # shown in the panel, translated


def err(msg, status: int = 400, user=None) -> JSONResponse:
    """Error shown by the RustDesk client, in the user's language if known, otherwise the site default."""
    return JSONResponse({"error": i18n.localize(msg, i18n.user_language(user))}, status_code=status)


def empty_ok() -> Response:
    return Response(status_code=200, content=b"")


async def body_json(request: Request) -> Any:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        return None
    if not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):   # RecursionError: JSON nested thousands of levels deep
        return None


def s_(v: Any, n: int = 255) -> str:
    """A value as the client sent it, cut to n characters (credentials, codes, ids: compared, never shown)."""
    return ("" if v is None else str(v))[:n]


def t_(v: Any, n: int = 255) -> str:
    """A text to store and show (names, notes, paths): cut to n characters, control characters taken out.
    Never refused, so a real client keeps working whatever its system reports."""
    return validate.clean_line(v, n)


SQLITE_INT = 2**63   # SQLite integers are 64-bit: a bigger number in a query or a row is an OverflowError


def i_(v: Any, default: int = 0) -> int:
    """A whole number from client JSON: an int (or a finite float) within SQLite's range, or a string of
    ASCII digits with an optional minus; anything else is the default."""
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, float):
        v = int(v) if math.isfinite(v) else default
    if isinstance(v, str):
        text = v.strip()
        n = validate.plain_int(text.removeprefix("-"), 0, SQLITE_INT - 1)
        v = default if n is None else -n if text.startswith("-") else n
    return v if isinstance(v, int) and -SQLITE_INT < v < SQLITE_INT else default


def valid_id(v: Any) -> bool:
    return validate.rustdesk_id(v) is not None


# ---------------------------------------------------------------- token authentication

def bearer_user(request: Request, db: Session) -> tuple[User, ClientToken] | None:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    tok = auth[7:].strip()
    if not tok or len(tok) > 200:
        return None
    ct = db.scalar(select(ClientToken).where(ClientToken.token_hash == token_hash(tok)))
    now = utcnow()
    if not ct or ct.revoked or ct.expires_at <= now or not accounts.can_use_account(ct.user):
        return None
    if now - ct.last_used_at > timedelta(minutes=5):  # sliding expiry, written at most every 5 min
        ct.last_used_at = now
        ct.expires_at = now + timedelta(days=get_settings().client_token_days)
        db.commit()
    return ct.user, ct


# Something that could be a real token: ours (secrets.token_urlsafe(32), 43 characters), another API server's,
# a JWT. Anything shaped like this that matches no ClientToken is "stale", never "malformed", whatever its length.
_PLAUSIBLE_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{16,200}")


def report_bad_request(request: Request, db: Session, reason: str, kind: str = "bad_request") -> None:
    """A malformed request (kind "bad_request") or a well-formed but unknown token ("unknown_token"): a failed
    attempt for the built-in protection and a security.bad_request notice, the first
    time in the counting window. The caller commits."""
    ip = client_ip(request)
    ipguard.fail(db, ip, kind)
    if ipguard.first_in_window(ip, "bad_request") and ipguard.notice_allowed():
        events.emit("security.bad_request", db, ip=ip, path=request.url.path, reason=reason)


def _bearer_problem(request: Request, db: Session) -> str | None:
    """What is wrong with the Bearer token: "malformed" (empty, odd or control characters, too short, over 200
    characters), "stale" (plausible token characters, 16-200 of them, but no ClientToken: a deleted user, a
    restored backup, clients moved from another API server) or None (no Bearer token, or one that exists, even
    if expired or revoked)."""
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    tok = auth[7:].strip()
    if not tok or len(tok) > 200:
        return "malformed"
    if db.scalar(select(ClientToken.id).where(ClientToken.token_hash == token_hash(tok))) is not None:
        return None
    return "stale" if _PLAUSIBLE_TOKEN.fullmatch(tok) else "malformed"


def require_user(request: Request, db: Session = Depends(get_db)) -> tuple[User, ClientToken]:
    res = bearer_user(request, db)
    if not res:
        problem = _bearer_problem(request, db)
        if problem:
            # a stale token is usually a real client that lost its sign-in: it counts toward a ban only
            # when "unknown token" is switched on in Protection (off by default)
            report_bad_request(request, db, "token", "bad_request" if problem == "malformed" else "unknown_token")
            db.commit()
        raise _Unauthorized()
    return res


class _Unauthorized(Exception):
    pass


def user_payload(u: User) -> dict:
    return {"name": u.username, "display_name": u.display_name or u.username, "email": u.email,
            "note": u.note, "status": 1 if u.active else 0, "is_admin": bool(u.is_admin), "info": {}}


# ---------------------------------------------------------------- login

@router.get("/login-options")
def login_options():
    return []


@router.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict):
        report_bad_request(request, db, "body")
        db.commit()
        return err("Invalid request")
    ip = client_ip(request)
    if body.get("type") == "email_code":
        return _login_second_step(request, db, body, ip)

    username = s_(body.get("username"), 64).strip().lower()
    password = s_(body.get("password"), 256)
    user = db.scalar(select(User).where(User.username == username))
    if user_locked(user, "client"):
        verify_password(None, password)
        record_attempt(db, "client", username, ip, False, "locked")
        db.commit()
        return err("Wrong username or password")
    ok = verify_password(user, password)
    if not ok or not user or not user.active:
        register_failure(user, "client", db)
        record_attempt(db, "client", username, ip, False, "bad_credentials")
        db.commit()
        return err("Wrong username or password")
    if not accounts.can_use_account(user):
        record_attempt(db, "client", username, ip, False, "email_unverified")
        db.commit()
        return err("This account isn't active yet: confirm your email address with the link we sent you", user=user)
    maybe_rehash(user, password)

    if user.totp_enabled:
        secret = new_token()
        db.query(PendingClientLogin).filter(PendingClientLogin.user_id == user.id).delete()
        db.add(PendingClientLogin(secret_hash=token_hash(secret), user_id=user.id))
        record_attempt(db, "client", username, ip, True, "password_ok")
        db.commit()
        return {"type": "email_check", "tfa_type": "tfa_check", "secret": secret,
                "user": {"name": user.username}}
    return _issue_token(request, db, user, body, ip)


def _login_second_step(request: Request, db: Session, body: dict, ip: str):
    secret = s_(body.get("secret"), 200)
    pending = db.scalar(select(PendingClientLogin).where(PendingClientLogin.secret_hash == token_hash(secret))) if secret else None
    if not pending or utcnow() - pending.created_at > PENDING_LOGIN_TTL:
        return err("The sign-in session expired, please try again")
    user = db.get(User, pending.user_id)
    if (not user or not user.active or user_locked(user, "client")
            or s_(body.get("username"), 64).strip().lower() != user.username):
        return err("The sign-in session expired, please try again")
    code = s_(body.get("tfaCode") or body.get("verificationCode"), 12)
    step = check_totp(user.totp_secret or "", code, user.totp_last_step)
    if step is None:
        pending.attempts += 1
        record_attempt(db, "client", user.username, ip, False, "totp")
        if pending.attempts >= 5:
            db.delete(pending)
            register_failure(user, "client", db)
        db.commit()
        return err("Invalid code", user=user)
    user.totp_last_step = step
    db.delete(pending)
    return _issue_token(request, db, user, body, ip)


def _issue_token(request: Request, db: Session, user: User, body: dict, ip: str):
    rd_id = t_(body.get("id"), 64)
    uuid = s_(body.get("uuid"), 128)
    dinfo = body.get("deviceInfo") if isinstance(body.get("deviceInfo"), dict) else {}
    tok = new_token()
    now = utcnow()
    # only one active token per (user, device)
    if rd_id:
        db.query(ClientToken).filter(ClientToken.user_id == user.id, ClientToken.rd_id == rd_id,
                                     ClientToken.revoked.is_(False)).update({"revoked": True})
    db.add(ClientToken(token_hash=token_hash(tok), user_id=user.id, rd_id=rd_id, uuid=uuid,
                       device_name=t_(dinfo.get("name")), ip=ip, created_at=now, last_used_at=now,
                       expires_at=now + timedelta(days=get_settings().client_token_days)))
    if valid_id(rd_id):
        dev = db.scalar(select(Device).where(Device.rd_id == rd_id))
        if dev and dev.uuid and dev.uuid == uuid:
            first = dev.user_id is None
            dev.user_id = user.id
            if first:
                events.emit("device.assigned", db, rd_id=rd_id, hostname=dev.hostname, user=user.username)
    register_success(user, "client")
    record_attempt(db, "client", user.username, ip, True, "login")
    db.commit()
    return {"type": "access_token", "access_token": tok, "user": user_payload(user)}


@router.post("/currentUser")
def current_user(auth=Depends(require_user)):
    return user_payload(auth[0])


@router.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    res = bearer_user(request, db)
    if res:
        res[1].revoked = True
        db.commit()
    return empty_ok()


# ---------------------------------------------------------------- heartbeat / sysinfo

def _device(db: Session, rd_id: str, uuid: str) -> tuple[Device | None, bool]:
    """(device, uuid_matches)."""
    dev = db.scalar(select(Device).where(Device.rd_id == rd_id))
    if not dev:
        return None, True
    # once bound to a UUID, the device only accepts requests with the same UUID
    return dev, (not dev.uuid or dev.uuid == uuid)


@router.post("/heartbeat")
async def heartbeat(request: Request, db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict) or not valid_id(body.get("id")):
        return {}
    dev, same = _device(db, body["id"], s_(body.get("uuid"), 128))
    if not dev:
        return {"sysinfo": 1}
    if not same:
        return {}
    conns = [c for c in body.get("conns") or [] if isinstance(c, int) and not isinstance(c, bool)
             and 0 <= c < 2**31][:100] if isinstance(body.get("conns"), list) else []
    dev.last_seen = utcnow()
    dev.last_ip = client_ip(request)
    dev.conns = len(conns)
    dev.active_conns = json.dumps(conns)
    if body.get("ver"):
        dev.version = dev.version or _ver_str(i_(body.get("ver")))
    resp: dict = {}
    pending = [c for c in json.loads(dev.pending_disconnect or "[]") if c in conns]
    if pending:
        resp["disconnect"] = pending
    dev.pending_disconnect = "[]"
    if not dev.sysinfo_at:
        resp["sysinfo"] = 1
    db.commit()
    return resp


def _ver_str(v: int) -> str:
    # 1005040 -> 1.5.4 (inverse of get_version_number)
    if v <= 0:
        return ""
    last = (v % 1000) // 10
    v //= 1000
    return f"{v // 1000}.{v % 1000}.{last}"


@router.post("/sysinfo")
async def sysinfo(request: Request, db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict) or not valid_id(body.get("id")):
        return PlainTextResponse("ID_NOT_FOUND")
    rd_id, uuid = body["id"], s_(body.get("uuid"), 128)
    is_new = False
    dev, same = _device(db, rd_id, uuid)
    if dev and not same:
        log.warning("sysinfo for %s with a different uuid from %s: ignored", rd_id, client_ip(request))
        events.emit("api.uuid_mismatch", db, rd_id=rd_id, ip=client_ip(request))
        db.commit()
        return PlainTextResponse("SYSINFO_UPDATED")  # avoids endless retries
    if not dev:
        ip = client_ip(request)
        recent = db.scalar(select(func.count()).select_from(Device).where(
            Device.first_ip_key == ip_key(ip), Device.first_seen >= utcnow() - timedelta(hours=1)))
        if not uuid or recent >= MAX_NEW_DEVICES_PER_IP_HOUR or db.query(Device).count() >= MAX_DEVICES:
            log.warning("registration of device %s from %s rejected (limit)", rd_id, ip)
            events.emit("api.device_rejected", db, rd_id=rd_id, ip=ip)
            db.commit()
            return PlainTextResponse("SYSINFO_UPDATED")
        dev = Device(rd_id=rd_id, first_ip_key=ip_key(ip))
        db.add(dev)
        is_new = True
    now = utcnow()
    dev.uuid = dev.uuid or uuid
    dev.hostname = t_(body.get("hostname"))
    dev.os_username = t_(body.get("username"))
    dev.os = t_(body.get("os"))
    dev.cpu = t_(body.get("cpu"))
    dev.memory = t_(body.get("memory"), 64)
    dev.version = t_(body.get("version"), 32)
    dev.sysinfo_json = json.dumps({t_(k, 64): t_(v, 512) for k, v in list(body.items())[:40]}, ensure_ascii=False)
    dev.sysinfo_at = now
    dev.last_seen = now
    dev.last_ip = client_ip(request)
    if is_new:
        events.emit("device.new", db, rd_id=rd_id, hostname=dev.hostname, os=dev.os, ip=dev.last_ip)
    db.commit()
    return PlainTextResponse("SYSINFO_UPDATED")


@router.post("/sysinfo_ver")
def sysinfo_ver():
    return PlainTextResponse("")


# ---------------------------------------------------------------- audit (from the controlled device)

def _known_device(db: Session, body: dict) -> bool:
    if not valid_id(body.get("id")):
        return False
    dev, same = _device(db, body["id"], s_(body.get("uuid"), 128))
    return bool(dev and same)


def _over_quota(db: Session, model, rd_id: str) -> bool:
    n = db.scalar(select(func.count()).select_from(model).where(
        model.rd_id == rd_id, model.created_at >= utcnow() - timedelta(hours=1)))
    return (n or 0) >= MAX_AUDIT_PER_DEVICE_HOUR


def _dup(db: Session, nonce: str) -> bool:
    """True if the nonce has already been seen; otherwise records it."""
    if not nonce:
        return False
    if db.get(AuditNonce, nonce):
        return True
    db.add(AuditNonce(nonce=nonce))
    return False


@router.post("/audit/conn")
async def audit_conn(request: Request, db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict):
        return empty_ok()
    rd_id = s_(body.get("id"), 64)
    # "legacy" note from the controlling side: {"id": <peer>, "session_id", "note"}
    if "note" in body and "action" not in body and "peer" not in body:
        sid = s_(body.get("session_id"), 64)
        if not sid or sid == "0":
            return empty_ok()
        row = db.scalar(select(AuditConn).where(AuditConn.rd_id == rd_id, AuditConn.session_id == sid,
                                                AuditConn.created_at >= utcnow() - timedelta(days=1))
                        .order_by(AuditConn.id.desc()))
        if row:
            row.note = validate.clean_block(body.get("note"), 512)
            db.commit()
        return empty_ok()
    if not _known_device(db, body):
        return empty_ok()
    nonce = s_(body.get("nonce"), 64)
    if _dup(db, nonce):
        return empty_ok()
    conn_id = i_(body.get("conn_id"))
    session_id = s_(body.get("session_id"), 64)
    action = s_(body.get("action"), 32)
    since = utcnow() - timedelta(days=2)
    row = db.scalar(select(AuditConn).where(AuditConn.rd_id == rd_id, AuditConn.conn_id == conn_id,
                                            AuditConn.created_at >= since, AuditConn.closed_at.is_(None))
                    .order_by(AuditConn.id.desc()))
    now = utcnow()
    if action == "new" or not row:
        if _over_quota(db, AuditConn, rd_id):
            return empty_ok()
        row = AuditConn(rd_id=rd_id, conn_id=conn_id, action="new", nonce=nonce, ip=t_(body.get("ip"), 64),
                        raw=json.dumps(body)[:4000])
        db.add(row)
        if action == "new":
            events.emit("device.connection", db, rd_id=rd_id, ip=row.ip)
    if session_id and session_id != "0":
        row.session_id = session_id
    if isinstance(body.get("peer"), list):
        peer = body["peer"] + ["", ""]
        row.peer_id, row.peer_name = t_(peer[0], 64), t_(peer[1])
        row.conn_type = i_(body.get("type"))
        parts = [PRIMARY_AUTH.get(i_(body.get("primary_auth")), "")]
        if body.get("two_factor"):
            parts.append("+ " + TWO_FACTOR.get(i_(body.get("two_factor")), "2FA"))
        row.auth = " ".join(p for p in parts if p)[:64]
        row.action = "authorized"
        row.authorized_at = now
    if action == "close":
        row.action = "closed" if row.authorized_at else "rejected/cancelled"
        row.closed_at = now
    db.commit()
    return empty_ok()


@router.post("/audit/file")
async def audit_file(request: Request, db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict) or not _known_device(db, body):
        return empty_ok()
    nonce = s_(body.get("nonce"), 64)
    if not _over_quota(db, AuditFile, body["id"]) and not _dup(db, nonce):
        db.add(AuditFile(rd_id=body["id"], peer_id=t_(body.get("peer_id"), 64), path=t_(body.get("path"), 2000),
                         is_file=bool(body.get("is_file")), direction=i_(body.get("type")),
                         info=validate.clean_block(body.get("info"), 4000), nonce=nonce, raw=json.dumps(body)[:8000]))
        db.commit()
    return empty_ok()


@router.post("/audit/alarm")
async def audit_alarm(request: Request, db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict) or not _known_device(db, body):
        return empty_ok()
    nonce = s_(body.get("nonce"), 64)
    if not _over_quota(db, AuditAlarm, body["id"]) and not _dup(db, nonce):
        db.add(AuditAlarm(rd_id=body["id"], alarm_type=i_(body.get("typ")), info=validate.clean_block(body.get("info"), 4000),
                          nonce=nonce, raw=json.dumps(body)[:8000]))
        events.emit("device.alarm", db, rd_id=body["id"], alarm_type=i_(body.get("typ")), info=t_(body.get("info"), 500))
        db.commit()
    return empty_ok()


@router.get("/audit/conn/active")
def audit_conn_active(request: Request, id: str = "", session_id: str = "",
                      auth=Depends(require_user), db: Session = Depends(get_db)):
    if not session_id or session_id == "0" or not can_see_rd_id(db, auth[0], id[:64]):
        return JSONResponse("")
    row = db.scalar(select(AuditConn).where(AuditConn.rd_id == id[:64], AuditConn.session_id == session_id[:64])
                    .order_by(AuditConn.id.desc()))
    return JSONResponse(str(row.id) if row else "")


@router.put("/audit")
async def audit_note(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    body = await body_json(request)
    if not isinstance(body, dict):
        report_bad_request(request, db, "body")
        db.commit()
        return err("Invalid request")
    row = db.get(AuditConn, i_(body.get("guid"), -1))
    if row and can_see_rd_id(db, auth[0], row.rd_id):
        row.note = validate.clean_block(body.get("note"), 512)
        db.commit()
    return empty_ok()


# ---------------------------------------------------------------- groups / accessible devices

def _paginate(request: Request, items: list) -> dict:
    cur = max(1, i_(request.query_params.get("current"), 1))
    size = min(100, max(1, i_(request.query_params.get("pageSize"), 100)))
    return {"total": len(items), "data": items[(cur - 1) * size: cur * size]}


def _visible_users(db: Session, me: User) -> list[User]:
    """Admins: every active user. Others: themselves and the direct members of their effective groups."""
    if me.is_admin:
        return list(db.scalars(select(User).where(User.active.is_(True)).order_by(User.username)))
    members = select(UserGroup.user_id).where(UserGroup.group_id.in_(effective_groups_stmt(me.id)))
    return list(db.scalars(select(User).where(User.active.is_(True), or_(User.id == me.id, User.id.in_(members)))
                           .order_by(User.username)))


def _device_group_name(dev: Device, names: dict[int, str], unassigned: str) -> str:
    """The device's group; for a personal device the owner's primary group; for an unassigned one the label."""
    if dev.group:
        return dev.group.name
    if dev.user:
        return names.get(dev.user.primary_group_id or 0, "")
    return unassigned


@router.get("/device-group/accessible")
def device_groups(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    me = auth[0]
    stmt = select(Group).order_by(Group.name)
    if not me.is_admin:
        stmt = stmt.where(Group.id.in_(effective_groups_stmt(me.id)))
    names = [g.name for g in db.scalars(stmt)]
    sees_unassigned = me.is_admin or bool(db.scalar(
        select(Group.id).where(Group.id.in_(direct_groups_stmt(me.id)), Group.sees_unassigned.is_(True)).limit(1)))
    if sees_unassigned:
        names.append(i18n.gettext(i18n.user_language(me), UNASSIGNED_LABEL))
    return _paginate(request, [{"name": n} for n in names])


@router.get("/users")
def users(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    me = auth[0]
    rows = []
    for u in _visible_users(db, me):
        p = user_payload(u)
        if u.id != me.id and not me.is_admin:
            p["note"], p["email"] = "", ""
        rows.append(p)
    return _paginate(request, rows)


@router.get("/peers")
def peers(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    rows = []
    me = auth[0]
    names = dict(db.execute(select(Group.id, Group.name)).all())
    unassigned = i18n.gettext(i18n.user_language(me), UNASSIGNED_LABEL)
    for d in db.scalars(visible_devices_stmt(me).order_by(Device.rd_id)
                        .options(selectinload(Device.user), selectinload(Device.group))):
        rows.append({
            "id": d.rd_id, "status": 1, "user": d.user.username if d.user else "",
            "user_name": d.user.username if d.user else "",
            "device_group_name": _device_group_name(d, names, unassigned),
            "note": " — ".join(x for x in (d.alias, d.note) if x),
            "info": {"username": d.os_username, "os": d.os, "device_name": d.alias or d.hostname},
        })
    return _paginate(request, rows)


# ---------------------------------------------------------------- address book (see §8 of the protocol)
# "Shared" mode: personal address book + shared address books assigned from the panel.
# The legacy endpoints (/api/ab, /api/ab/get) remain for old clients and work on the personal one.

async def _ab_body(request: Request, kind: type):
    body = await body_json(request)
    if not isinstance(body, kind):
        raise ab.AbError("Invalid request")
    return body


def _ab_action(fn):
    """Address book actions answer 200 with an EMPTY body on success, otherwise {"error"}."""
    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        db = kwargs["db"]
        try:
            await fn(*args, **kwargs)
        except ab.AbError as e:
            db.rollback()
            return err(e, e.status)
        db.commit()
        return empty_ok()
    return wrapper


@router.post("/ab/personal")
def ab_personal(auth=Depends(require_user), db: Session = Depends(get_db)):
    return {"guid": ab.personal_book(db, auth[0]).guid}


@router.post("/ab/settings")
def ab_settings(auth=Depends(require_user)):
    return {"max_peer_one_ab": ab.MAX_PEERS_PER_BOOK}


@router.post("/ab/shared/profiles")
def ab_shared_profiles(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    rows = [{"guid": b.guid, "name": b.name, "owner": b.owner.username if b.owner else "",
             "note": b.note, "rule": rule, "info": {}}
            for b, rule in ab.shared_books_for(db, auth[0])]
    return _paginate(request, rows)


@router.post("/ab/peers")
def ab_peers(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], request.query_params.get("ab", ""), ab.READ)
    peers = db.scalars(select(AbPeer).where(AbPeer.book_id == book.id).order_by(AbPeer.rd_id)).all()
    return _paginate(request, [ab.peer_json(book, p) for p in peers])


@router.post("/ab/tags/{guid}")
def ab_tags(guid: str, auth=Depends(require_user), db: Session = Depends(get_db)):
    return ab.tags_json(db, ab.book_for(db, auth[0], guid, ab.READ))


@router.post("/ab/peer/add/{guid}")
@_ab_action
async def ab_peer_add(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    ab.add_peer(db, book, await _ab_body(request, dict))


@router.put("/ab/peer/update/{guid}")
@_ab_action
async def ab_peer_update(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    ab.update_peer(db, book, await _ab_body(request, dict))


@router.delete("/ab/peer/{guid}")
@_ab_action
async def ab_peer_delete(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    ab.delete_peers(db, book, await _ab_body(request, list))


@router.post("/ab/tag/add/{guid}")
@_ab_action
async def ab_tag_add(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    body = await _ab_body(request, dict)
    ab.add_tag(db, book, body.get("name"), body.get("color"))


@router.put("/ab/tag/rename/{guid}")
@_ab_action
async def ab_tag_rename(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    body = await _ab_body(request, dict)
    ab.rename_tag(db, book, body.get("old"), body.get("new"))


@router.put("/ab/tag/update/{guid}")
@_ab_action
async def ab_tag_update(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    body = await _ab_body(request, dict)
    ab.update_tag(db, book, body.get("name"), body.get("color"))


@router.delete("/ab/tag/{guid}")
@_ab_action
async def ab_tag_delete(guid: str, request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.book_for(db, auth[0], guid, ab.WRITE)
    ab.delete_tags(db, book, await _ab_body(request, list))


@router.get("/ab")
def ab_get(auth=Depends(require_user), db: Session = Depends(get_db)):
    return {"data": ab.export_legacy(db, ab.personal_book(db, auth[0]))}


@router.post("/ab/get")
def ab_get_legacy(auth=Depends(require_user), db: Session = Depends(get_db)):
    book = ab.personal_book(db, auth[0])
    return {"data": ab.export_legacy(db, book), "updated_at": book.updated_at.isoformat()}


@router.post("/ab")
async def ab_put(request: Request, auth=Depends(require_user), db: Session = Depends(get_db)):
    raw = await request.body()
    if len(raw) > MAX_AB_BYTES:
        return err("The address book is too big")
    try:
        body = json.loads(raw or b"{}")
        data = body.get("data", "")
        if not isinstance(data, str):
            raise ValueError
        book = ab.personal_book(db, auth[0])
        ab.import_legacy(db, book, data)
    except (ValueError, AttributeError, TypeError, RecursionError):
        db.rollback()
        return err("Invalid address book")
    db.commit()
    return empty_ok()


# unsupported "Pro" endpoints: explicit response instead of 405
@router.post("/devices/deploy")
def deploy():
    return {"result": "NOT_ENABLED"}


@router.post("/devices/cli")
def devices_cli():
    return PlainTextResponse("Not supported by this server", status_code=404)
