"""Shared helpers for the web panel: client IP, templates, admin sessions, CSRF, language."""
from __future__ import annotations

import ipaddress
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from markupsafe import Markup
from sqlalchemy.orm import Session, joinedload

from . import accounts, client_config, i18n, validate
from .config import get_settings
from .version import __version__
from .db import get_db, utcnow
from .models import AdminLog, AdminSession, User
from .security import consteq, new_token, token_hash

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["settings"] = get_settings
templates.env.globals["version"] = __version__
templates.env.globals["paths"] = {
    "forgot": accounts.FORGOT_PATH, "download": client_config.DOWNLOAD_PATH,
    "zip": client_config.ZIP_NAME, "script": client_config.SCRIPT_NAME,
}


@pass_context
def _csrf_field(ctx) -> Markup:
    """The hidden CSRF field that every panel form needs."""
    return Markup('<input type="hidden" name="csrf" value="%s">') % ctx.get("csrf", "")


templates.env.globals["csrf_field"] = _csrf_field


def _fmt_dt(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") + " UTC" if dt else "—"


templates.env.filters["dt"] = _fmt_dt
# stored values put back into a form: without control characters (old rows, client data), so saving the form
# unchanged passes the same checks as a new value
templates.env.filters["oneline"] = lambda s, max_len=10_000: validate.clean_line(s, max_len)
templates.env.filters["multiline"] = lambda s: validate.clean_block(s, 10_000)
templates.env.filters["port"] = validate.port_or_blank
templates.env.globals["conn_types"] = {0: "Remote desktop", 1: "File transfer", 2: "Port forward/RDP", 3: "Camera", 4: "Terminal"}
templates.env.globals["file_dirs"] = {0: "From the remote PC", 1: "To the remote PC"}
templates.env.globals["alarm_types"] = {
    0: "IP not in the allow list", 1: "More than 30 failed attempts", 2: "More than 6 attempts in 1 minute",
    6: "Too many IPv6 attempts", 7: "Terminal login: waiting", 8: "Terminal login: concurrency",
    9: "Session scope violation", 10: "ID not in the allow list",
}


def client_address(request) -> tuple[str, bool]:
    """(real IP, whether it came from X-Real-IP). nginx sets X-Real-IP; we trust it only if the connection comes
    from a private network. Without it the address is the direct peer: when that is private, it is usually the
    reverse proxy itself, shared by every request."""
    peer = request.client.host if request.client else ""
    try:
        trusted = ipaddress.ip_address(peer).is_private or ipaddress.ip_address(peer).is_loopback
    except ValueError:
        trusted = peer == "testclient"
    if trusted:
        real = request.headers.get("x-real-ip", "").strip()
        if real:
            try:
                return str(ipaddress.ip_address(real)), True
            except ValueError:
                pass
    return peer, False


def client_ip(request: Request) -> str:
    """Real IP of the request (see client_address)."""
    return client_address(request)[0]


class NeedLogin(Exception):
    pass


class AdminOnly(Exception):
    pass


class MustChangePassword(Exception):
    pass


PASSWORD_CHANGE_PATH = "/admin/password-change"


def same_origin(request: Request) -> bool:
    """Panel POSTs must come from the panel itself."""
    s = get_settings()
    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    u = urlparse(origin)
    if not u.scheme or not u.hostname:
        return False
    if s.cookie_secure:
        return u.scheme == "https" and u.hostname == s.public_host and u.port in (None, 443)
    return u.hostname in (s.public_host, "testserver")


def render_with_pre(request: Request, name: str, ctx: dict, status: int = 200, max_age: int = 900):
    """Public forms: the page carries a one-off value that the form sends back and that also sits in a cookie
    (with same_origin, it stops forms posted from other sites or by bots that don't keep cookies)."""
    s = get_settings()
    pre = new_token()
    resp = render(request, name, {**ctx, "pre": pre}, status=status)
    resp.set_cookie(s.pre_cookie, pre, max_age=max_age, path="/", secure=s.cookie_secure, httponly=True,
                    samesite="strict")
    return resp


def pre_ok(request: Request, pre: str) -> bool:
    return same_origin(request) and bool(pre) and consteq(pre, request.cookies.get(get_settings().pre_cookie, ""))


def set_lang_cookie(resp, code: str):
    """Remembers the language for visitors and the sign-in page (empty = site default)."""
    if code:
        resp.set_cookie(i18n.COOKIE, code, max_age=365 * 86400, path="/", secure=get_settings().cookie_secure,
                        httponly=True, samesite="lax")
    else:
        resp.delete_cookie(i18n.COOKIE, path="/")
    return resp


SESSION_TOUCH = timedelta(seconds=60)   # last_seen is written at most once a minute


def load_session(request: Request, db: Session) -> AdminSession | None:
    s = get_settings()
    tok = request.cookies.get(s.admin_cookie)
    if not tok or len(tok) > 200:
        return None
    sess = (db.query(AdminSession).options(joinedload(AdminSession.user))
            .filter_by(token_hash=token_hash(tok)).one_or_none())
    if not sess:
        return None
    now = utcnow()
    expired = (
        now - sess.last_seen > timedelta(minutes=s.admin_idle_minutes)
        or now - sess.created_at > timedelta(hours=s.admin_max_hours)
        or not sess.user.active
    )
    if expired:
        db.delete(sess)
        db.commit()
        return None
    if now - sess.last_seen >= SESSION_TOUCH:
        sess.last_seen = now
        db.commit()
    return sess


def admin_session(request: Request, db: Session = Depends(get_db)) -> AdminSession:
    sess = load_session(request, db)
    if not sess or sess.stage != "full":
        raise NeedLogin()
    request.state.admin = sess
    request.state.lang = i18n.user_language(sess.user)
    if sess.user.must_change_password and request.url.path != PASSWORD_CHANGE_PATH:
        raise MustChangePassword()
    return sess


async def check_csrf(request: Request, sess: AdminSession = Depends(admin_session)) -> AdminSession:
    if request.method == "POST":
        form = await request.form()
        if not same_origin(request) or not consteq(str(form.get("csrf", "")), sess.csrf_token):
            raise HTTPException(403, "Invalid request (CSRF)")
    elif request.method == "PUT":   # raw-body uploads send the token in a header
        if not same_origin(request) or not consteq(request.headers.get("x-csrf-token", ""), sess.csrf_token):
            raise HTTPException(403, "Invalid request (CSRF)")
    return sess


def current_user(request: Request) -> User:
    """The signed-in user (set by admin_session)."""
    return request.state.admin.user


def require_admin(sess: AdminSession = Depends(check_csrf)) -> AdminSession:
    """Pages and actions reserved for the Administrator level."""
    if not sess.user.is_admin:
        raise AdminOnly()
    return sess


def audit(db: Session, request: Request, user: User | None, action: str, detail: str = "") -> None:
    db.add(AdminLog(
        user_id=user.id if user else None,
        username=user.username if user else "",
        action=action, detail=detail[:2000], ip=client_ip(request),
    ))


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def lang_of(request: Request) -> str:
    """Language of this request: the logged-in user's choice, then the visitor's cookie, then the site default."""
    code = getattr(request.state, "lang", None)
    if i18n.valid(code):
        return code
    code = request.cookies.get(i18n.COOKIE, "")
    return code if i18n.valid(code) else i18n.default_language()


def tr(request: Request, msg: str, **kw) -> str:
    return i18n.gettext(lang_of(request), msg, **kw)


def render(request: Request, name: str, ctx: dict | None = None, status: int = 200):
    ctx = dict(ctx or {})
    sess = getattr(request.state, "admin", None)
    _ = i18n.translator(lang_of(request))
    ctx.setdefault("sess", sess)
    ctx.setdefault("me", sess.user if sess else None)
    ctx.setdefault("csrf", sess.csrf_token if sess else "")
    ctx.setdefault("is_admin", bool(sess and sess.user.is_admin))
    if ctx["is_admin"] and sess.stage == "full":
        from . import admincp_update
        ctx.setdefault("admincp_update", admincp_update.available())
    m = request.query_params.get("m", "")
    ctx.setdefault("msg", "" if m in WARNINGS else MESSAGES.get(m, ""))
    ctx.setdefault("warning", MESSAGES[m] if m in WARNINGS else "")
    ctx["msg"] = i18n.localize(ctx["msg"], _.lang)
    ctx["warning"] = i18n.localize(ctx["warning"], _.lang)
    ctx["error"] = i18n.localize(ctx.get("error"), _.lang)
    ctx["_"] = _
    ctx["lang"] = _.lang
    ctx["languages"] = i18n.LANGUAGES
    ctx["default_lang"] = i18n.default_language()
    ctx["here"] = request.url.path
    return templates.TemplateResponse(request, name, ctx, status_code=status)


def bad_request_page(request: Request, error):
    """The 400 page for a value the server refuses (see validate.py): the message and a way back."""
    back = request.headers.get("referer", "")
    path = urlparse(back).path if same_origin(request) and back else ""
    return render(request, "bad_request.html", {"error": error, "back": validate.local_path(path, "/admin/")}, 400)


WARNINGS = {"broadcast_no_email"}   # MESSAGES shown in the warning banner: done, but not all of it

MESSAGES = {
    "saved": "Changes saved.",
    "created": "Created.",
    "deleted": "Deleted.",
    "unlocked": "The user is unlocked.",
    "ip_unblocked": "The address is unblocked.",
    "ip_banned": "The ban is on.",
    "ip_listed": "Added to the list.",
    "ip_unlisted": "Removed from the list.",
    "revoked": "Access revoked.",
    "pwd": "Password updated.",
    "dl_on": "Public download turned on.",
    "dl_off": "Public download turned off.",
    "disconnect": "Disconnect requested: it will happen within a few seconds.",
    "ab_name": "That address book name is not valid or is already taken.",
    "ts_pending": "Cloudflare accepts these Turnstile keys: complete the test below to switch to them.",
    "ts_on": "New Turnstile keys are now active.",
    "mail_ok": "Test email sent: check your inbox.",
    "verify_sent": "Confirmation email sent: the address becomes valid once the link is opened (within 48 hours).",
    "verify_limit": "Too many confirmation emails in the last hour: try again later.",
    "nomail": "Outgoing email is not set up (Settings), so the confirmation email could not be sent.",
    "created_nomail": "User created, but outgoing email is not set up: they can't sign in until they confirm their email. Set up email in Settings, then press \"Resend confirmation email\".",
    "broadcast_queued": "The message is queued and goes out within moments.",
    "broadcast_no_email": "The message is queued for Telegram, but outgoing email is not set up, so no email was sent.",
    "forbidden": "That page is for administrators only.",
    "totp_reset": "Two-step verification reset: the user will set it up again at the next sign-in.",
    "lang": "Language changed.",
    "gmail_ok": "Gmail token saved.",
    "gmail_removed": "Gmail token removed.",
    "client_uploaded": "File uploaded.",
    "client_mode": "Distribution mode changed.",
    "client_published": "Version published.",
    "client_release_deleted": "Version deleted.",
    "client_file_deleted": "File deleted.",
    "client_token_rotated": "New update link created. Rebuild and redistribute your clients with it.",
    "client_delivery_set": "File delivery changed.",
    "client_delivery_tested": "The test passed. You can turn this delivery mode on now.",
    "client_official_fetched": "The official version was downloaded and checked. Publish it when you are ready.",
    "client_no_windows": "The published rebuilt version has no Windows file, so there is nothing to download for Windows. Upload one or publish another version.",
    "client_key_rotated": "New update key created. Rebuild and redistribute your clients with it.",
}
