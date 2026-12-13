"""Configuration: base values from environment variables (the .env file, through docker compose),
plus the changes administrators save on the Settings page (see settings_store)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from functools import lru_cache
from urllib.parse import urlparse

# Cloudflare's official test keys: they ALWAYS pass. Used only until real keys are set;
# the panel shows a warning meanwhile.
TURNSTILE_TEST_SITE_KEY = "1x00000000000000000000AA"
TURNSTILE_TEST_SECRET_KEY = "1x0000000000000000000000000000000AA"
TURNSTILE_TEST_PREFIXES = ("1x0000", "2x0000", "3x0000")   # every Cloudflare test secret starts like this


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return int(v) if v else default


@dataclass(frozen=True)
class Settings:
    public_url: str = ""      # required: PUBLIC_URL in .env
    id_server: str = ""       # required: ID_SERVER in .env
    relay_server: str = ""    # empty = same as ID_SERVER
    key_file: str = "/run/rustdesk/id_ed25519.pub"
    database_url: str = "sqlite:////data/rustfox-admincp.db"

    turnstile_site_key: str = TURNSTILE_TEST_SITE_KEY
    turnstile_secret_key: str = TURNSTILE_TEST_SECRET_KEY
    turnstile_verify_url: str = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

    cookie_secure: bool = True
    admin_idle_minutes: int = 30
    admin_max_hours: int = 12
    client_token_days: int = 30
    totp_issuer: str = "RustFox AdminCP"
    default_language: str = "en"      # en | it | fr | es

    # Brute-force limits
    max_fail_per_user: int = 5        # failed attempts before a user is locked
    lockout_minutes: int = 15
    # Built-in protection (ipguard): bans by address, set on the Protection page
    ip_max_fail: int = 10             # failed attempts in the window before a ban
    ip_window_minutes: int = 10
    ip_ban_minutes: int = 60
    ip_recidive_bans: int = 3         # this many bans in ip_recidive_hours make the last one long (0 = off)
    ip_recidive_hours: int = 24
    ip_long_ban_days: int = 7
    ip_count_admin: str = "1"         # "1" = this reason counts as a failed attempt
    ip_count_client: str = "1"
    ip_count_account: str = "1"
    ip_count_download: str = "1"
    ip_count_bad_request: str = "1"
    ip_count_unknown_token: str = "0"
    security_log: str = "1"           # "1" = write the fail2ban log, "0" = don't
    security_log_file: str = "/data/logs/security.log"

    # A device counts as "online" if it sent a heartbeat in the last N seconds
    online_seconds: int = 90
    audit_retention_days: int = 365

    # Outgoing email (address confirmation and password reset).
    mail_transport: str = "smtp"      # smtp | gmail
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"   # starttls | ssl | none (none: only for a mail server on this host/LAN)
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    gmail_token_file: str = "/data/gmail/token.json"

    # Client distribution: update-signing key, uploaded clients, upload size limit.
    update_key_file: str = "/data/update-signing.key"
    clients_dir: str = "/data/clients"
    client_upload_max_mb: int = 1024
    update_check: bool = True         # daily look for a newer RustFox AdminCP (UPDATE_CHECK=0 turns it off)

    extra_hosts: tuple[str, ...] = field(default_factory=tuple)

    @property
    def mail_configured(self) -> bool:
        if not self.smtp_from:
            return False
        if self.mail_transport == "gmail":
            return os.path.isfile(self.gmail_token_file)
        return bool(self.smtp_host)

    @property
    def public_host(self) -> str:
        return urlparse(self.public_url).hostname or ""

    @property
    def turnstile_is_test(self) -> bool:
        return self.turnstile_secret_key.startswith(TURNSTILE_TEST_PREFIXES)

    @property
    def allowed_hosts(self) -> list[str]:
        return [self.public_host, "127.0.0.1", "localhost", *self.extra_hosts]

    @property
    def admin_cookie(self) -> str:
        return "__Host-rdadm" if self.cookie_secure else "rdadm"

    @property
    def pre_cookie(self) -> str:
        return "__Host-rdpre" if self.cookie_secure else "rdpre"

    def read_public_key(self) -> str:
        try:
            with open(self.key_file, encoding="ascii") as f:
                return f.read().strip()
        except OSError:
            return ""


@lru_cache
def base_settings() -> Settings:
    """Values from .env (or the defaults), without the changes made in the panel."""
    e = os.environ.get
    return Settings(
        public_url=e("PUBLIC_URL", "").strip().rstrip("/"),
        id_server=e("ID_SERVER", "").strip(),
        relay_server=(e("RELAY_SERVER", "") or e("ID_SERVER", "")).strip(),
        key_file=e("KEY_FILE", Settings.key_file),
        database_url=e("DATABASE_URL", Settings.database_url),
        turnstile_site_key=e("TURNSTILE_SITE_KEY") or TURNSTILE_TEST_SITE_KEY,
        turnstile_secret_key=e("TURNSTILE_SECRET_KEY") or TURNSTILE_TEST_SECRET_KEY,
        cookie_secure=_bool("COOKIE_SECURE", True),
        admin_idle_minutes=_int("ADMIN_IDLE_MINUTES", 30),
        admin_max_hours=_int("ADMIN_MAX_HOURS", 12),
        client_token_days=_int("CLIENT_TOKEN_DAYS", 30),
        totp_issuer=e("TOTP_ISSUER", Settings.totp_issuer),
        default_language=(e("DEFAULT_LANGUAGE", "en").strip().lower() or "en"),
        audit_retention_days=_int("AUDIT_RETENTION_DAYS", 365),
        security_log=("0" if e("SECURITY_LOG", "1").strip().lower() in ("0", "false", "no", "off") else "1"),
        security_log_file=e("SECURITY_LOG_FILE", "").strip() or Settings.security_log_file,
        mail_transport=(e("MAIL_TRANSPORT", "smtp").strip().lower() or "smtp"),
        smtp_host=e("SMTP_HOST", "").strip(),
        smtp_port=_int("SMTP_PORT", 587),
        smtp_security=(e("SMTP_SECURITY", "starttls").strip().lower() or "starttls"),
        smtp_user=e("SMTP_USER", "").strip(),
        smtp_password=e("SMTP_PASSWORD", ""),
        smtp_from=e("SMTP_FROM", "").strip(),
        gmail_token_file=e("GMAIL_TOKEN_FILE", Settings.gmail_token_file),
        update_key_file=e("UPDATE_KEY_FILE", Settings.update_key_file),
        clients_dir=e("CLIENTS_DIR", Settings.clients_dir),
        client_upload_max_mb=_int("CLIENT_UPLOAD_MAX_MB", 1024),
        update_check=_bool("UPDATE_CHECK", True),
        extra_hosts=tuple(h for h in e("EXTRA_HOSTS", "").split(",") if h),
    )


def config_problems(s: Settings) -> list[str]:
    """Configuration errors that stop the server from starting (messages for the logs)."""
    probs = []
    u = urlparse(s.public_url)
    if u.scheme not in ("https", "http") or not u.hostname or u.path not in ("", "/"):
        probs.append("PUBLIC_URL is missing or not valid (e.g. https://rustdesk.example.com)")
    elif u.scheme == "http" and s.cookie_secure:
        probs.append("PUBLIC_URL must start with https:// (the panel needs HTTPS)")
    if s.smtp_security not in ("starttls", "ssl", "none"):
        probs.append("SMTP_SECURITY must be starttls, ssl or none")
    if s.mail_transport not in ("smtp", "gmail"):
        probs.append("MAIL_TRANSPORT must be smtp or gmail")
    from .i18n import LANGUAGES   # i18n reads the settings lazily, so there's no import loop
    if s.default_language not in LANGUAGES:
        probs.append("DEFAULT_LANGUAGE must be one of: " + ", ".join(LANGUAGES))
    if not s.id_server:
        probs.append("ID_SERVER is missing (host name of your RustDesk hbbs server, e.g. rustdesk.example.com)")
    return probs


_overrides: dict = {}
_effective: Settings | None = None


def apply_overrides(values: dict) -> None:
    """Sets the values saved from the panel (called by settings_store)."""
    global _overrides, _effective
    _overrides = dict(values)
    _effective = replace(base_settings(), **_overrides) if _overrides else base_settings()


def get_settings() -> Settings:
    return _effective or base_settings()


def overrides() -> dict:
    return dict(_overrides)
