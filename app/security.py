"""Passwords, tokens, TOTP, brute-force limits."""
from __future__ import annotations

import hashlib
import ipaddress
import hmac
import secrets
import time
from datetime import timedelta

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import events
from .config import get_settings
from .db import utcnow
from .models import (
    AdminSession, AuditAlarm, AuditConn, AuditFile, AuditNonce, DownloadGrant, EmailToken, IpBan, LoginAttempt, PendingClientLogin, User,
)
from .i18n import Text
from .validate import ASCII_DIGITS

_ph = PasswordHasher()  # Argon2id, default parameters (RFC 9106 low-memory)
_DUMMY_HASH = _ph.hash(secrets.token_hex(16))

MIN_PASSWORD_LEN = 12


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(user: User | None, pw: str) -> bool:
    """Constant-time check, even when the user does not exist."""
    h = user.password_hash if user else _DUMMY_HASH
    try:
        ok = _ph.verify(h, pw)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        ok = False
    return ok and user is not None


def maybe_rehash(user: User, pw: str) -> None:
    if _ph.check_needs_rehash(user.password_hash):
        user.password_hash = _ph.hash(pw)


def password_problem(pw: str, username: str = ""):
    if len(pw) < MIN_PASSWORD_LEN:
        return Text("The password needs at least {n} characters.", n=MIN_PASSWORD_LEN)
    if len(pw) > 256:
        return "That password is too long."
    if username and username.lower() in pw.lower():
        return "The password can't contain the username."
    if len(set(pw)) < 5:
        return "That password is too repetitive."
    return None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def consteq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# ---------------------------------------------------------------- TOTP

def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=get_settings().totp_issuer)


def check_totp(secret: str, code: str, last_step: int) -> int | None:
    """Returns the step used if valid (and not already used), otherwise None."""
    code = "".join(ch for ch in (code or "") if ch in ASCII_DIGITS)   # not isdigit(): "²" would pass
    if len(code) != 6 or not secret:
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // totp.interval
    for step in (now_step - 1, now_step, now_step + 1):
        if step <= last_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


# ---------------------------------------------------------------- brute force

def ip_key(ip: str) -> str:
    """Key for per-IP limits: the full IPv4 address, the /64 prefix for IPv6."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip[:64]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


_LOGIN_FAILS = {"bad_credentials", "disabled", "locked", "totp"}   # the sign-in failures worth a notification
# failures that never count toward an IP ban (they still get their LoginAttempt row, the sign-in history):
# - email_unverified: the right password for an address that isn't confirmed yet, not an attack;
# - captcha: a failed captcha says nothing about the address (Cloudflare outage, wrong hostname for the keys),
#   and counting it could ban the administrators from the whole site.
_NOT_COUNTED = {"email_unverified", "captcha"}
NAME_SHOWN = 16   # an unknown user name longer than this is masked in the middle in notifications
NAME_MAX = 32


def masked_name(typed: str) -> str:
    """An unknown user name as notifications show it. People sometimes type their password there, so a name
    longer than NAME_SHOWN keeps only its first 3 and last 2 characters; short names stay readable."""
    name = " ".join((typed or "").split())[:NAME_MAX]
    if len(name) <= NAME_SHOWN:
        return name
    return name[:3] + "…" + name[-2:]


# where a failed attempt comes from -> the reason it counts as for the built-in protection (ipguard)
_GUARD_REASON = {"admin": "admin", "client": "client", "email": "account", "reset": "account",
                 "download": "download"}


def record_attempt(db: Session, source: str, username: str, ip: str, success: bool, reason: str = "") -> None:
    from . import ipguard
    db.add(LoginAttempt(source=source, username=username[:64], ip=ip, ip_key=ip_key(ip),
                        success=success, reason=reason))
    if success:
        return
    if reason not in _NOT_COUNTED:
        if source in _GUARD_REASON:
            ipguard.fail(db, ip, _GUARD_REASON[source])
    if source in ("admin", "client") and reason in _LOGIN_FAILS:
        name = username.strip().lower()[:64]
        known = db.scalar(select(User.id).where(User.username == name)) is not None
        if known:
            if ipguard.notice_allowed():
                events.emit("user.login_failed", db, username=name, ip=ip, source=source, reason=reason)
        elif ipguard.first_in_window(ip, "login_failed_unknown") and ipguard.notice_allowed():
            events.emit("security.login_failed_unknown", db, username=masked_name(username), ip=ip, source=source)


# Separate counters: failures from the RustDesk client (no captcha) don't lock the admin panel.
_FIELDS = {"admin": ("failed_count", "locked_until"), "client": ("client_failed_count", "client_locked_until")}


def user_locked(user: User | None, scope: str = "admin") -> bool:
    if not user:
        return False
    until = getattr(user, _FIELDS[scope][1])
    return bool(until and until > utcnow())


def register_failure(user: User | None, scope: str = "admin", db: Session | None = None) -> None:
    if not user:
        return
    s = get_settings()
    cnt_f, lock_f = _FIELDS[scope]
    n = (getattr(user, cnt_f) or 0) + 1
    locked = False
    if n >= s.max_fail_per_user:
        setattr(user, lock_f, utcnow() + timedelta(minutes=s.lockout_minutes))
        n = 0
        locked = True
    setattr(user, cnt_f, n)
    if locked and db is not None:
        events.emit("user.locked", db, username=user.username, source=scope)


def register_success(user: User, scope: str = "admin") -> None:
    cnt_f, lock_f = _FIELDS[scope]
    setattr(user, cnt_f, 0)
    setattr(user, lock_f, None)
    user.last_login_at = utcnow()


def prune(db: Session) -> None:
    """Periodic cleanup of the tables that grow on their own."""
    s = get_settings()
    now = utcnow()
    db.query(EmailToken).filter(EmailToken.created_at < now - timedelta(days=7)).delete()
    db.query(LoginAttempt).filter(LoginAttempt.created_at < now - timedelta(days=90)).delete()
    db.query(IpBan).filter(IpBan.until < now - timedelta(days=90)).delete()
    db.query(AuditNonce).filter(AuditNonce.created_at < now - timedelta(days=2)).delete()
    db.query(PendingClientLogin).filter(PendingClientLogin.created_at < now - timedelta(hours=1)).delete()
    db.query(DownloadGrant).filter(DownloadGrant.expires_at < now).delete()
    db.query(AdminSession).filter(
        (AdminSession.created_at < now - timedelta(hours=s.admin_max_hours))
        | (AdminSession.last_seen < now - timedelta(minutes=s.admin_idle_minutes))
    ).delete()
    for model in (AuditConn, AuditFile, AuditAlarm):
        db.query(model).filter(model.created_at < now - timedelta(days=s.audit_retention_days)).delete()
