"""Sends plain-text email, either through an SMTP server or through the Gmail API.

SMTP: STARTTLS or SSL with the server certificate checked. With 'starttls' the server must offer
STARTTLS, otherwise sending fails (protects against a man in the middle stripping the encryption).
Unencrypted SMTP ('none') is accepted only when the server is on this machine or on a private network,
e.g. a Postfix on the host reachable as host.docker.internal.

Gmail: uses an OAuth token (token.json, scope gmail.send) created once on a PC with
scripts/gmail-token.py and uploaded in Settings. The token file never leaves the server."""
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import tempfile
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

import httpx

from .config import Settings, get_settings
from .i18n import N_

log = logging.getLogger(__name__)

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")

GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.send"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
MAX_TOKEN_FILE = 16 * 1024


class MailError(Exception):
    pass


def normalize_email(v: str) -> str:
    return (v or "").strip().lower()


def valid_email(v: str) -> bool:
    return len(v) <= 254 and bool(EMAIL_RE.match(v))


def build(to: str, subject: str, body: str, lang: str = "en", s: Settings | None = None) -> EmailMessage:
    to = normalize_email(to)
    name, sender = parseaddr((s or get_settings()).smtp_from)
    if not valid_email(to) or not valid_email(sender.lower()):
        raise MailError("invalid email address")
    if any(c in subject for c in "\r\n"):
        raise MailError("invalid subject")
    msg = EmailMessage()
    msg["From"] = f"{name} <{sender}>" if name else sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@", 1)[1])
    msg["Auto-Submitted"] = "auto-generated"
    if re.fullmatch(r"[a-z]{2}", lang or ""):
        msg["Content-Language"] = lang
    msg.set_content(body)
    return msg


# ---------------------------------------------------------------- SMTP

def plain_smtp_allowed(host: str) -> bool:
    """True if every address of the host is loopback or private (local or LAN mail server)."""
    host = (host or "").split(":")[0].strip()
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0] for i in infos}
    try:
        return bool(addrs) and all(
            ipaddress.ip_address(a.split("%")[0]).is_private or ipaddress.ip_address(a.split("%")[0]).is_loopback
            for a in addrs)
    except ValueError:
        return False


def _send_smtp(msg: EmailMessage, s: Settings) -> None:
    host, port = s.smtp_host, s.smtp_port
    if ":" in host and host.count(":") == 1:
        host, p = host.split(":")
        port = int(p)
    ctx = ssl.create_default_context()  # checks the certificate and the host name
    try:
        if s.smtp_security == "ssl":
            server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=20)
        else:
            if s.smtp_security == "none" and not plain_smtp_allowed(host):
                raise MailError("unencrypted SMTP is only allowed for a server on this machine or a private network")
            server = smtplib.SMTP(host, port, timeout=20)
            server.ehlo()
            if s.smtp_security == "starttls":
                if not server.has_extn("starttls"):
                    server.quit()
                    raise MailError("the mail server doesn't offer STARTTLS: not sending")
                server.starttls(context=ctx)
                server.ehlo()
        with server:
            if s.smtp_user:
                server.login(s.smtp_user, s.smtp_password)
            server.send_message(msg)
    except MailError:
        raise
    except (OSError, smtplib.SMTPException, ssl.SSLError, ValueError) as exc:
        raise MailError(f"sending failed: {exc.__class__.__name__}: {exc}") from exc


# ---------------------------------------------------------------- Gmail API

def _parse_gmail_token(raw: bytes) -> tuple[dict, str | None]:
    """(token data, problem): the problem is an English description, or None if the token.json is usable."""
    if len(raw) > MAX_TOKEN_FILE:
        return {}, N_("The file is too big to be a token.json.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}, N_("The file isn't valid JSON.")
    if not isinstance(data, dict):
        return {}, N_("The file isn't a token.json.")
    for key in ("client_id", "client_secret", "refresh_token"):
        if not isinstance(data.get(key), str) or not data[key]:
            return data, N_("The token.json has no refresh_token, client_id or client_secret: create it again with scripts/gmail-token.py.")
    scopes = data.get("scopes") or data.get("scope") or []
    if isinstance(scopes, str):
        scopes = scopes.split()
    if scopes and GMAIL_SCOPE not in scopes:
        return data, N_("The token.json wasn't created for the gmail.send permission.")
    return data, None


def gmail_token_problem(raw: bytes) -> str | None:
    """Checks an uploaded token.json."""
    return _parse_gmail_token(raw)[1]


def save_gmail_token(raw: bytes) -> None:
    path = get_settings().gmail_token_file
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".token-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    _gmail_cache.clear()


def remove_gmail_token() -> bool:
    _gmail_cache.clear()
    try:
        os.unlink(get_settings().gmail_token_file)
        return True
    except FileNotFoundError:
        return False


def gmail_token_present() -> bool:
    return os.path.isfile(get_settings().gmail_token_file)


_gmail_cache: dict = {}   # access token kept in memory only, until shortly before it expires


def _gmail_access_token(client: httpx.Client, s: Settings) -> str:
    cached = _gmail_cache.get("token")
    if cached and _gmail_cache.get("exp", 0) > time.time() + 60:
        return cached
    try:
        with open(s.gmail_token_file, "rb") as f:
            raw = f.read(MAX_TOKEN_FILE + 1)
    except OSError as exc:
        raise MailError("Gmail token not found: upload token.json in Settings") from exc
    data, problem = _parse_gmail_token(raw)
    if problem:
        raise MailError(problem)
    r = client.post(GOOGLE_TOKEN_URL, data={
        "client_id": data["client_id"], "client_secret": data["client_secret"],
        "refresh_token": data["refresh_token"], "grant_type": "refresh_token"})
    if r.status_code != 200:
        # don't log the body: it may echo parts of the request
        raise MailError(f"Google refused the token (HTTP {r.status_code}): create a new token.json")
    body = r.json()
    _gmail_cache.update(token=body["access_token"], exp=time.time() + int(body.get("expires_in", 3600)))
    return body["access_token"]


def _send_gmail(msg: EmailMessage, s: Settings) -> None:
    raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
    try:
        with httpx.Client(timeout=20) as client:
            token = _gmail_access_token(client, s)
            r = client.post(GMAIL_SEND_URL, json={"raw": raw}, headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as exc:
        raise MailError(f"sending through Gmail failed: {exc.__class__.__name__}") from exc
    if r.status_code == 401:
        _gmail_cache.clear()
    if r.status_code not in (200, 202):
        raise MailError(f"Gmail refused the message (HTTP {r.status_code})")


# ---------------------------------------------------------------- entry points

def send(to: str, subject: str, body: str, lang: str = "en", s: Settings | None = None) -> None:
    """Sends with the current settings, or with `s` (the settings test uses values not saved yet)."""
    s = s or get_settings()
    if not s.mail_configured:
        raise MailError("outgoing email isn't set up")
    msg = build(to, subject, body, lang, s)
    if s.mail_transport == "gmail":
        _send_gmail(msg, s)
    else:
        _send_smtp(msg, s)


def send_quietly(to: str, subject: str, body: str, lang: str = "en") -> None:
    """For background tasks: logs the error instead of raising it."""
    try:
        send(to, subject, body, lang)
    except MailError as exc:
        log.warning("Email to %s not sent: %s", to, exc)
