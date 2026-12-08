"""User email: address confirmation and password reset with single-use links.

Codes are random (256 bits), stored only as a hash, single use and with an expiry. In links they sit after
the '#' (fragment): the browser doesn't send them to the server when loading the page, so they never end up
in nginx or server logs, nor in the Referer header. Emails are written in the recipient's language."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, or_, select

from . import i18n
from .config import get_settings
from .db import utcnow
from .mailer import normalize_email, valid_email
from .models import EmailToken, User
from .security import new_token, token_hash

VERIFY_TTL = timedelta(hours=48)
RESET_TTL = timedelta(minutes=30)
MAX_MAILS_PER_HOUR = {"verify": 5, "reset": 3}
VERIFY_PATH = "/account/verify-email"
RESET_PATH = "/account/reset-password"
FORGOT_PATH = "/account/forgot-password"


def can_use_account(u: User) -> bool:
    """The account can be used (panel and client): active and with a confirmed email, unless exempt."""
    return bool(u.active and (u.email_verified_at or u.verification_exempt))


def email_problem(db, email: str, exclude_uid: int | None = None) -> str | None:
    if not valid_email(email):
        return i18n.N_("That email address isn't valid.")
    q = select(User.id).where(or_(func.lower(User.email) == email, func.lower(User.pending_email) == email))
    if exclude_uid:
        q = q.where(User.id != exclude_uid)
    if db.scalar(q):
        return i18n.N_("Another user already has that email address.")
    return None


def _recent_count(db, user: User, purpose: str) -> int:
    since = utcnow() - timedelta(hours=1)
    return db.scalar(select(func.count()).select_from(EmailToken).where(
        EmailToken.user_id == user.id, EmailToken.purpose == purpose, EmailToken.created_at >= since)) or 0


def _issue(db, user: User, purpose: str, email: str, ip: str) -> str | None:
    """A new code (cancels earlier unused ones); None if the hourly sending limit was reached."""
    if _recent_count(db, user, purpose) >= MAX_MAILS_PER_HOUR[purpose]:
        return None
    now = utcnow()
    db.query(EmailToken).filter(EmailToken.user_id == user.id, EmailToken.purpose == purpose,
                                EmailToken.used_at.is_(None)).update({"used_at": now})
    tok = new_token()
    ttl = VERIFY_TTL if purpose == "verify" else RESET_TTL
    db.add(EmailToken(token_hash=token_hash(tok), user_id=user.id, purpose=purpose, email=email, ip=ip[:64],
                      created_at=now, expires_at=now + ttl))
    return tok


def valid_token(db, raw: str, purpose: str) -> EmailToken | None:
    if not raw or len(raw) > 200:
        return None
    t = db.scalar(select(EmailToken).where(EmailToken.token_hash == token_hash(raw)))
    if not t or t.purpose != purpose or t.used_at or t.expires_at <= utcnow():
        return None
    return t


def _link(path: str, tok: str) -> str:
    return f"{get_settings().public_url}{path}#t={tok}"


def _t(user: User):
    """Translator in the recipient's language, plus the language code."""
    lang = i18n.user_language(user)
    return i18n.translator(lang), lang


def _greeting(_, u: User) -> str:
    return _("Hi {name},", name=u.display_name or u.username)


# ---------------------------------------------------------------- address confirmation

def verification_mail(db, user: User, ip: str = "") -> tuple[str, str, str, str] | None:
    """(recipient, subject, body, language) of the confirmation email, or None if there's nothing to
    confirm or the hourly limit was reached."""
    email = user.pending_email or (user.email if not user.email_verified_at else "")
    if not email:
        return None
    tok = _issue(db, user, "verify", email, ip)
    if not tok:
        return None
    _, lang = _t(user)
    body = "\n\n".join([
        _greeting(_, user),
        _("To activate your RustFox AdminCP account ({username}), please confirm this email address: open the "
          "link below and press \"Confirm\".", username=user.username),
        _link(VERIFY_PATH, tok),
        _("The link works for {hours} hours and only once.", hours=int(VERIFY_TTL.total_seconds() // 3600)) + "\n"
        + _("If you weren't expecting this email, you can simply ignore it."),
    ]) + "\n"
    return email, _("Please confirm your email address"), body, lang


def confirm_email(db, t: EmailToken) -> User | None:
    user = db.get(User, t.user_id)
    if not user:
        return None
    if t.email not in (normalize_email(user.pending_email), normalize_email(user.email)):
        return None  # the address changed after the email was sent: the link no longer counts
    t.used_at = utcnow()
    if user.pending_email and normalize_email(user.pending_email) == t.email:
        user.email, user.pending_email = t.email, ""
    user.email_verified_at = utcnow()
    return user


def set_email(user: User, email: str) -> bool:
    """Sets a new address to confirm. True if a confirmation email has to be sent."""
    email = normalize_email(email)
    if email == normalize_email(user.email):
        user.pending_email = ""
        return False
    if user.email_verified_at:
        user.pending_email = email   # the old address keeps working until the new one is confirmed
    else:
        user.email, user.pending_email = email, ""
    return True


# ---------------------------------------------------------------- password reset

def find_for_reset(db, email: str) -> User | None:
    email = normalize_email(email)
    if not valid_email(email):
        return None
    u = db.scalar(select(User).where(func.lower(User.email) == email))
    return u if u and u.active and u.email_verified_at else None


def reset_mail(db, user: User, ip: str) -> tuple[str, str, str, str] | None:
    tok = _issue(db, user, "reset", normalize_email(user.email), ip)
    if not tok:
        return None
    _, lang = _t(user)
    when = utcnow().strftime("%Y-%m-%d %H:%M")
    body = "\n\n".join([
        _greeting(_, user),
        _("Someone asked to reset the password of the RustFox AdminCP account \"{username}\" "
          "({when} UTC, from IP address {ip}).", username=user.username, when=when, ip=ip),
        _("Was it you? If so, open this link to choose a new password:"),
        _link(RESET_PATH, tok),
        _("The link works for {minutes} minutes and only once.", minutes=int(RESET_TTL.total_seconds() // 60)),
        _("If it wasn't you, just ignore this email: your password stays the same and nobody can change it "
          "without this link. If you keep getting requests you didn't make, let your administrator know."),
    ]) + "\n"
    return normalize_email(user.email), _("Did you ask to reset your password?"), body, lang


def password_changed_mail(user: User, ip: str) -> tuple[str, str, str, str]:
    _, lang = _t(user)
    body = "\n\n".join([
        _greeting(_, user),
        _("The password of your RustFox AdminCP account \"{username}\" was just changed using the reset link "
          "(IP address {ip}). All RustDesk client sign-ins have been closed.", username=user.username, ip=ip),
        _("If this wasn't you, tell your administrator right away."),
    ]) + "\n"
    return normalize_email(user.email), _("Your password was changed"), body, lang
