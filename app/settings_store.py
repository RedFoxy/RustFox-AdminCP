"""Settings that administrators can change from the panel.

Changes are stored in the settings table as "cfg.<name>" and take precedence over .env; removing one
goes back to the .env value. PUBLIC_URL, the database and the key file stay in .env only.
In an emergency: `python -m app.cli reset-settings`.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, replace

from sqlalchemy import select

from . import config, security_log
from .i18n import LANGUAGES, UserError
from .models import Setting
from .validate import digits, has_control

PREFIX = "cfg."
PENDING = "pending."          # Turnstile keys waiting for their test
RELOAD_SECONDS = 15           # periodic reload (e.g. after reset-settings from the shell)
HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?")


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    kind: str          # host | int | text | choice | secret
    group: str
    help: str = ""
    lo: int = 0
    hi: int = 0
    optional: bool = False
    choices: tuple = ()


G_SERVER, G_SESSIONS, G_PROTECT, G_MISC, G_MAIL = (
    "RustDesk server", "Sessions", "Sign-in protection", "General", "Outgoing email")
# shown on the Protection page (/admin/protection), not on the Settings page
G_BANS, G_COUNTS = "Address bans", "What counts as a failed attempt"
PROTECTION_GROUPS = (G_BANS, G_COUNTS)
ON_OFF = (("1", "Enabled"), ("0", "Disabled"))

FIELDS = [
    Field("id_server", "ID server (hbbs)", "host", G_SERVER,
          "Used in the configuration string and in the installer. It doesn't change the hbbs server itself: "
          "update that too."),
    Field("relay_server", "Relay server (hbbr)", "host", G_SERVER),
    Field("admin_idle_minutes", "Sign out after inactivity (minutes)", "int", G_SESSIONS, lo=5, hi=240),
    Field("admin_max_hours", "Longest session (hours)", "int", G_SESSIONS, lo=1, hi=72),
    Field("client_token_days", "Client sign-ins last (days)", "int", G_SESSIONS,
          "Sliding expiry: it renews as long as the client is used.", lo=1, hi=365),
    Field("max_fail_per_user", "Failed attempts before a user is locked", "int", G_PROTECT, lo=3, hi=50),
    Field("lockout_minutes", "Lock duration (minutes)", "int", G_PROTECT, lo=1, hi=1440),
    Field("security_log", "Security log for fail2ban", "choice", G_PROTECT,
          "Writes one line per ban to /data/logs/security.log, so fail2ban on the host can block the same address.",
          choices=(("1", "Enabled"), ("0", "Disabled"))),
    Field("ip_max_fail", "Failed attempts before a ban", "int", G_BANS, lo=3, hi=500),
    Field("ip_window_minutes", "Counting window (minutes)", "int", G_BANS,
          "The count starts at the first failure and goes back to zero when the window ends.", lo=1, hi=1440),
    Field("ip_ban_minutes", "Ban length (minutes)", "int", G_BANS, lo=1, hi=10080),
    Field("ip_recidive_bans", "Bans before a long ban (0 = off)", "int", G_BANS,
          "An address that gets this many bans within the period below gets a long ban instead.", lo=0, hi=20),
    Field("ip_recidive_hours", "Period for counting bans (hours)", "int", G_BANS, lo=1, hi=720),
    Field("ip_long_ban_days", "Long ban length (days)", "int", G_BANS, lo=1, hi=365),
    Field("ip_count_admin", "Wrong password in the panel (also with two-step verification or a locked user)",
          "choice", G_COUNTS, choices=ON_OFF),
    Field("ip_count_client", "Wrong password from the RustDesk client", "choice", G_COUNTS, choices=ON_OFF),
    Field("ip_count_account", "Failed password reset or email confirmation", "choice", G_COUNTS,
          choices=ON_OFF),
    Field("ip_count_download", "Wrong download code", "choice", G_COUNTS, choices=ON_OFF),
    Field("ip_count_bad_request", "Malformed client token or API request", "choice", G_COUNTS,
          "An empty or garbled token, one shorter than 16 or longer than 200 characters, and API requests that make no sense.",
          choices=ON_OFF),
    Field("ip_count_unknown_token", "Unknown client token that could be real", "choice", G_COUNTS,
          "A token that looks like a real one (ours, another API server's, a JWT) but matches no sign-in. "
          "Clients whose sign-in was lost (a deleted user, a restored backup, clients moved from another server) "
          "send these too: an office behind one address could get banned.", choices=ON_OFF),
    Field("default_language", "Default language", "choice", G_MISC,
          "Used for visitors and for users who haven't picked a language. Each user can choose their own.",
          choices=tuple(LANGUAGES.items())),
    Field("online_seconds", "A device is online if seen in the last (seconds)", "int", G_MISC, lo=30, hi=3600),
    Field("audit_retention_days", "Keep the audit log for (days)", "int", G_MISC, lo=7, hi=3650),
    Field("totp_issuer", "Name shown in the authenticator app", "text", G_MISC,
          "Applies to two-step verification set up from now on.", lo=1, hi=64),
    Field("mail_transport", "Send email with", "choice", G_MAIL,
          "Email is needed to confirm addresses and to reset passwords.",
          choices=(("smtp", "An SMTP server"), ("gmail", "Gmail (Google API)"))),
    Field("smtp_from", "Sender", "text", G_MAIL,
          "E.g. RustFox AdminCP <noreply@example.com>. With Gmail, use the Google account's address "
          "(or one of its aliases).", lo=0, hi=255),
    Field("smtp_host", "SMTP server", "host", G_MAIL,
          "Your provider's server, or a mail server on this machine (host.docker.internal) or on your LAN. "
          "Empty = email turned off.", optional=True),
    Field("smtp_port", "Port", "int", G_MAIL, "Usually 587 with STARTTLS, 465 with SSL, 25 for a local server.",
          lo=1, hi=65535),
    Field("smtp_security", "Encryption", "choice", G_MAIL,
          "The server certificate is always checked. \"None\" is only allowed for a server on this machine "
          "or your private network.",
          choices=(("starttls", "STARTTLS"), ("ssl", "SSL/TLS"), ("none", "None (local server only)"))),
    Field("smtp_user", "SMTP user", "text", G_MAIL, "Leave empty if the server doesn't need a login.",
          lo=0, hi=255),
    Field("smtp_password", "SMTP password", "secret", G_MAIL,
          "Never shown: leave empty to keep the current one.", lo=0, hi=255),
]
BY_NAME = {f.name: f for f in FIELDS}
TURNSTILE = ("turnstile_site_key", "turnstile_secret_key")
ALL_NAMES = {*BY_NAME, *TURNSTILE}

_loaded_at = 0.0


def _rows(db, prefix: str) -> dict[str, str]:
    rows = db.scalars(select(Setting).where(Setting.key.like(prefix + "%"))).all()
    return {r.key[len(prefix):]: r.value for r in rows}


def _convert(name: str, raw: str):
    f = BY_NAME.get(name)
    return int(raw) if f and f.kind == "int" else raw


def load(db) -> None:
    """Applies the saved values to the configuration (invalid ones are ignored)."""
    global _loaded_at
    values = {}
    for name, raw in _rows(db, PREFIX).items():
        if name not in ALL_NAMES:
            continue
        try:
            values[name] = _convert(name, raw)
        except ValueError:
            continue
    config.apply_overrides(values)
    _loaded_at = time.monotonic()
    security_log.prepare()   # the log may have just been switched on: fail2ban needs the file to exist


def maybe_reload(session_factory) -> None:
    if time.monotonic() - _loaded_at < RELOAD_SECONDS:
        return
    db = session_factory()
    try:
        load(db)
    finally:
        db.close()


def get_value(db, key: str) -> str:
    row = db.get(Setting, key)
    return row.value if row else ""


def put_value(db, key: str, value: str | None) -> None:
    """Writes a row of the settings table; None removes it."""
    row = db.get(Setting, key)
    if value is None:
        if row:
            db.delete(row)
        return
    if not row:
        row = Setting(key=key)
        db.add(row)
    row.value = value


def validate(name: str, raw: str):
    """The converted value, or a UserError with a message for the person."""
    f = BY_NAME[name]
    raw = (raw or "").strip()
    if f.optional and not raw:
        return ""
    if f.kind == "choice":
        if raw not in {k for k, _ in f.choices}:
            raise UserError("{field}: this value isn't allowed", field=f.label)
        return raw
    if f.name == "smtp_from" and raw:
        from email.utils import parseaddr
        from .mailer import valid_email
        _, addr = parseaddr(raw)
        if not valid_email(addr.lower()) or has_control(raw):
            raise UserError("{field}: this isn't a valid address", field=f.label)
        return raw
    if f.kind == "host":
        if not HOST_RE.fullmatch(raw):
            raise UserError("{field}: enter a host name or IP address, optionally with :port", field=f.label)
        return raw
    if f.kind == "int":
        if not digits(raw) or len(raw) > 10:   # ASCII digits only: int() would also take "١٢" or "1_0"
            raise UserError("{field}: must be a number", field=f.label)
        v = int(raw)
        if not f.lo <= v <= f.hi:
            raise UserError("{field}: between {lo} and {hi}", field=f.label, lo=f.lo, hi=f.hi)
        if f.name == "ip_recidive_bans" and v == 1:
            raise UserError("{field}: 0 turns it off, otherwise between 2 and {hi}", field=f.label, hi=f.hi)
        return v
    if not f.lo <= len(raw) <= f.hi or has_control(raw):
        raise UserError("{field}: {lo} to {hi} characters", field=f.label, lo=f.lo, hi=f.hi)
    return raw


def save(db, values: dict[str, str], reset: set[str]) -> list[str]:
    """Saves the form fields and returns the names that changed. Raises UserError if something is wrong."""
    base, cur = config.base_settings(), config.get_settings()
    changed = []
    clean = _clean(values, reset)
    for name in BY_NAME:
        if name in reset:
            if name in config.overrides():
                put_value(db, PREFIX + name, None)
                changed.append(name)
            continue
        if name not in clean or clean[name] == getattr(cur, name):
            continue
        # same as .env: no override stored
        put_value(db, PREFIX + name, None if clean[name] == getattr(base, name) else str(clean[name]))
        changed.append(name)
    _check_consistency(clean, reset)
    return changed


def _clean(values: dict[str, str], reset: set[str]) -> dict:
    clean = {}
    for name in BY_NAME:
        if name in reset or name not in values:
            continue
        if BY_NAME[name].kind == "secret" and not values[name]:
            continue  # empty secret field = unchanged
        clean[name] = validate(name, values[name])
    return clean


def candidate(values: dict[str, str], reset: set[str]) -> config.Settings:
    """The settings the form would give, without saving anything. Raises UserError like save()."""
    clean = _clean(values, reset)
    _check_consistency(clean, reset)
    base = config.base_settings()
    clean.update({n: getattr(base, n) for n in reset & set(BY_NAME)})
    return replace(config.get_settings(), **clean)


def _check_consistency(clean: dict, reset: set[str]) -> None:
    base, cur = config.base_settings(), config.get_settings()

    def val(n):
        return getattr(base, n) if n in reset else clean.get(n, getattr(cur, n))
    if val("admin_idle_minutes") > val("admin_max_hours") * 60:
        raise UserError("The inactivity timeout can't be longer than the longest session.")
    if val("smtp_security") == "none" and val("smtp_host"):
        from .mailer import plain_smtp_allowed
        if not plain_smtp_allowed(val("smtp_host")):
            raise UserError("Unencrypted email is only allowed for a mail server on this machine or your "
                            "private network. Use STARTTLS or SSL for an external server.")


def source(name: str) -> str:
    return "panel" if name in config.overrides() else ".env"


# ---------------------------------------------------------------- Turnstile, in two steps

def turnstile_key_problem(site_key: str, secret: str) -> UserError | None:
    if not re.fullmatch(r"0x[A-Za-z0-9_-]{10,100}", site_key or ""):
        return UserError("The Site Key isn't valid (it starts with 0x).")
    if not re.fullmatch(r"0x[A-Za-z0-9_-]{10,200}", secret or ""):
        return UserError("The Secret Key isn't valid (it starts with 0x).")
    return None


def set_pending_turnstile(db, site_key: str, secret: str) -> None:
    put_value(db, PENDING + "turnstile_site_key", site_key)
    put_value(db, PENDING + "turnstile_secret_key", secret)


def pending_turnstile(db) -> tuple[str, str] | None:
    p = _rows(db, PENDING)
    if p.get("turnstile_site_key") and p.get("turnstile_secret_key"):
        return p["turnstile_site_key"], p["turnstile_secret_key"]
    return None


def clear_pending_turnstile(db) -> None:
    for n in TURNSTILE:
        put_value(db, PENDING + n, None)


def activate_pending_turnstile(db) -> bool:
    p = pending_turnstile(db)
    if not p:
        return False
    put_value(db, PREFIX + "turnstile_site_key", p[0])
    put_value(db, PREFIX + "turnstile_secret_key", p[1])
    clear_pending_turnstile(db)
    return True


def reset_turnstile(db) -> None:
    for n in TURNSTILE:
        put_value(db, PREFIX + n, None)
    clear_pending_turnstile(db)


def reset_all(db) -> int:
    rows = db.scalars(select(Setting).where(
        Setting.key.like(PREFIX + "%") | Setting.key.like(PENDING + "%"))).all()
    for r in rows:
        db.delete(r)
    return len(rows)
