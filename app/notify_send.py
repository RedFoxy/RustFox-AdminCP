"""Sends the notification queue (see the notifications spec, "Coda e invio").

Telegram: once a minute, one grouped message per chat (split under 4096 characters), 5 attempts.
Email: one summary per user every `notify.email_interval` minutes, in the user's language, 3 attempts.
Priority rows (manual messages) don't wait for either cycle. A failed channel is reported once per round
on the other one; a failure notice that itself fails is never reported again, so the two can't bounce.

The bot token never ends up in logs, errors or stored text: Telegram errors are cleaned before use and a
filter hides it in the httpx request log."""
from __future__ import annotations

import asyncio
import logging
import re
import smtplib
from datetime import datetime, timedelta

import httpx
from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from . import events, mailer, notify_format, notify_rules, settings_store, validate
from .config import get_settings
from .db import SessionLocal, utcnow
from .i18n import default_language, user_language
from .models import NotifyOutbox, User

log = logging.getLogger("rustfox.notify")

EMAIL_INTERVAL = "notify.email_interval"   # minutes
LAST_TELEGRAM = "notify.last_telegram"
LAST_DIGEST = "notify.last_digest"
EMAIL_INTERVALS = (15, 60, 360, 1440)
DEFAULT_EMAIL_INTERVAL = 60

TELEGRAM_API = "https://api.telegram.org"
TELEGRAM_EVERY = timedelta(seconds=60)
SLACK = timedelta(seconds=2)       # the loop wakes up a little late or early: still the same minute
TELEGRAM_ATTEMPTS = 5
EMAIL_ATTEMPTS = 3
PRIORITY_RETRY = timedelta(seconds=60)
KEEP = timedelta(days=14)
TICK = 60                          # seconds between rounds when nothing wakes the loop
COALESCE = 2                       # seconds to wait after a wake-up, so a burst goes in one round
REASON_MAX = 200
ROUND_MAX = 5000                   # rows per channel and round, oldest first: the rest goes next round

_BOT_URL = re.compile(r"(/bot)[^/\s\"'<>]+")
_TOKEN_LIKE = re.compile(r"\b\d{5,}:[A-Za-z0-9_-]{20,}")


def redact(text: str, token: str = "") -> str:
    """Removes the bot token from a text (URLs with /bot<token>/ and the token itself)."""
    if token:
        text = text.replace(token, "<hidden>")
    return _TOKEN_LIKE.sub("<hidden>", _BOT_URL.sub(r"\1<hidden>", text))


class _HideBotToken(logging.Filter):
    """httpx logs every request URL, and Telegram's has the token in it."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:   # a broken record is not our business
            return True
        clean = redact(msg)
        if clean != msg:
            record.msg, record.args = clean, ()
        return True


# a logger's filters don't apply to its children, so each httpcore module logger gets one too
for _name in ("httpx", "httpcore", "httpcore.connection", "httpcore.http11", "httpcore.http2",
              "httpcore.proxy", "httpcore.socks"):
    _logger = logging.getLogger(_name)
    if not any(isinstance(f, _HideBotToken) for f in _logger.filters):
        _logger.addFilter(_HideBotToken())


class TelegramError(Exception):
    """A message Telegram didn't take. The text never contains the token; retry_after is set on a 429."""

    def __init__(self, message: str, retry_after: int | None = None, code: str = "telegram_error", detail: str = ""):
        super().__init__(redact(message))
        self.retry_after = retry_after
        # for notifications: a stable code and a non-prose detail (HTTP status, exception class), translated later
        self.code, self.detail = code, detail


def _client() -> httpx.Client:
    return httpx.Client(timeout=10)   # certificates checked (httpx default)


def telegram_send(token: str, chat: str, text: str) -> None:
    """Sends one HTML message to a chat. Raises TelegramError."""
    url = f"{TELEGRAM_API}/bot{token}/sendMessage"
    data = {"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    try:
        with _client() as client:
            r = client.post(url, json=data)
    except httpx.HTTPError as exc:
        # `from None`: the original exception carries the request URL, and with it the token
        raise TelegramError(redact(f"Telegram could not be reached: {exc.__class__.__name__}: {exc}", token),
                            code="telegram_unreachable", detail=exc.__class__.__name__) from None
    try:
        body = r.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    if r.status_code == 200 and body.get("ok", True):
        return
    if r.status_code == 429:
        params = body.get("parameters") if isinstance(body.get("parameters"), dict) else {}
        try:
            wait = int(params.get("retry_after") or r.headers.get("retry-after") or 30)
        except (TypeError, ValueError):
            wait = 30
        raise TelegramError(f"Telegram asked to wait {wait} seconds", retry_after=max(1, wait),
                            code="telegram_rate_limited", detail=str(wait))
    desc = " ".join(str(body.get("description") or "").split())[:REASON_MAX]
    raise TelegramError(redact(f"Telegram refused the message (HTTP {r.status_code})" + (f": {desc}" if desc else ""),
                               token), code="telegram_refused", detail=str(r.status_code))   # the description stays in the log


# ---------------------------------------------------------------- the queue

def _time(raw: str) -> datetime | None:
    try:
        return datetime.fromisoformat(raw) if raw else None
    except ValueError:
        return None


def _due(db: Session, key: str, every: timedelta, now: datetime) -> bool:
    """True (and the time saved) when the cycle saved under `key` is due."""
    last = _time(settings_store.get_value(db, key))
    if last is not None and last <= now and now - last < every - SLACK:
        return False
    settings_store.put_value(db, key, now.isoformat())
    db.commit()
    return True


def _ready(db: Session, channel: str, now: datetime, priority: bool | None = None) -> list[NotifyOutbox]:
    q = select(NotifyOutbox).where(NotifyOutbox.channel == channel, NotifyOutbox.status == "pending",
                                   or_(NotifyOutbox.next_try_at.is_(None), NotifyOutbox.next_try_at <= now))
    if priority is not None:
        q = q.where(NotifyOutbox.priority.is_(priority))
    return list(db.scalars(q.order_by(NotifyOutbox.id).limit(ROUND_MAX)))


def _by_target(rows: list[NotifyOutbox]) -> dict[str, list[NotifyOutbox]]:
    out: dict[str, list[NotifyOutbox]] = {}
    for r in rows:
        out.setdefault(r.target, []).append(r)
    return out


def _sent(rows: list[NotifyOutbox], now: datetime) -> None:
    for r in rows:
        r.status, r.sent_at, r.next_try_at = "sent", now, None


def _failed_attempt(rows: list[NotifyOutbox], now: datetime, limit: int) -> list[NotifyOutbox]:
    """Counts a failed attempt; returns the rows that just ran out of attempts."""
    gone = []
    for r in rows:
        r.attempts = (r.attempts or 0) + 1
        if r.attempts >= limit:
            r.status, r.next_try_at = "failed", None
            gone.append(r)
        elif r.priority:
            r.next_try_at = now + PRIORITY_RETRY
    return gone


def _worth_reporting(gone: list[NotifyOutbox], about_other: str) -> bool:
    """One failure notice per round. Rows that were themselves a notice about the other channel failing
    don't count, otherwise two broken channels would keep reporting each other."""
    return any(r.event != about_other for r in gone)


def flush_telegram(db: Session, now: datetime) -> None:
    """Sends the Telegram rows: everything once a minute, priority rows right away."""
    token, _general = notify_rules.telegram_settings(db)
    if not token:
        return   # not set up: the rows wait
    due = _due(db, LAST_TELEGRAM, TELEGRAM_EVERY, now)
    rows = _ready(db, "telegram", now, None if due else True)
    if not rows:
        return
    lang = default_language()
    gone: list[NotifyOutbox] = []
    chats: set[str] = set()
    reason = ("", "")
    for chat, chat_rows in _by_target(rows).items():
        messages = notify_format.telegram_messages(chat_rows, lang)
        for i, (text, covered) in enumerate(messages):
            try:
                telegram_send(token, chat, text)
            except Exception as exc:
                rest = [r for _text, rs in messages[i:] for r in rs]
                msg = redact(str(exc), token)
                if isinstance(exc, TelegramError) and exc.retry_after is not None:
                    log.info("Telegram asked to wait %s s before writing to chat %s", exc.retry_after, chat)
                    for r in rest:
                        r.next_try_at = now + timedelta(seconds=exc.retry_after)
                else:
                    log.warning("Telegram message to chat %s not sent: %s", chat, msg)
                    lost = _failed_attempt(rest, now, TELEGRAM_ATTEMPTS)
                    if lost:
                        gone += lost
                        chats.add(chat)
                        reason = ((exc.code, exc.detail) if isinstance(exc, TelegramError)
                                  else ("telegram_error", exc.__class__.__name__))
                db.commit()
                break
            _sent(covered, now)
            db.commit()
    if _worth_reporting(gone, "notify.email_failed"):
        events.emit("notify.telegram_failed", db, chats=sorted(chats), **_reason_payload(*reason))
        db.commit()


def _email_interval(db: Session) -> timedelta:
    try:
        minutes = int(settings_store.get_value(db, EMAIL_INTERVAL) or DEFAULT_EMAIL_INTERVAL)
    except ValueError:
        minutes = DEFAULT_EMAIL_INTERVAL
    return timedelta(minutes=minutes if minutes in EMAIL_INTERVALS else DEFAULT_EMAIL_INTERVAL)


_MAIL_CODES = (   # start of the mailer's message -> stable code (translated by notify_format.REASON_LABELS)
    ("sending failed:", "smtp_send_failed"), ("sending through Gmail failed", "gmail_send_failed"),
    ("Gmail token not found", "gmail_token_missing"), ("Google refused the token", "gmail_token_refused"),
    ("Gmail refused the message", "gmail_refused"), ("invalid email address", "invalid_address"),
    ("invalid subject", "invalid_subject"), ("unencrypted SMTP", "smtp_unencrypted"),
    ("the mail server doesn't offer STARTTLS", "smtp_no_starttls"), ("outgoing email isn't set up", "not_set_up"),
)


def _mail_reason(exc: Exception) -> tuple[str, str]:
    """A stable reason code for a failed email, safe to log and to send on: (code, detail) where the
    detail is an exception class or an HTTP status, never the server's reply text (it could quote addresses
    or credentials)."""
    if isinstance(exc, mailer.MailError):
        text = str(exc)
        code = next((c for start, c in _MAIL_CODES if text.startswith(start)), "email_error")
        parts = text.split(": ")
        detail = ""
        if code in ("smtp_send_failed", "gmail_send_failed"):
            detail = parts[1] if code == "smtp_send_failed" and len(parts) > 1 else parts[-1]
        else:
            m = re.search(r"HTTP (\d+)", text)
            detail = m.group(1) if m else ""
    else:
        code, detail = "email_error", exc.__class__.__name__
    secret = get_settings().smtp_password
    if secret:
        detail = detail.replace(secret, "<hidden>")
    return code, " ".join(detail.split())[:REASON_MAX]


def _reason_payload(code: str, detail: str = "") -> dict:
    return {"reason": code, **({"detail": detail} if detail else {})}


def _server_down(exc: Exception) -> bool:
    """True when a failed email says the mail server can't be used at all right now (connection, TLS,
    sign-in, setup), not that this one message or recipient was refused: the other emails would wait for
    the same timeout, so the round stops."""
    if not isinstance(exc, mailer.MailError):
        return False
    cause = exc.__cause__
    if cause is not None:
        return not isinstance(cause, (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError))
    msg = str(exc)
    return not (msg.startswith("invalid") or msg.startswith("Gmail refused the message (HTTP 400)"))


def _mail(db: Session, rows: list[NotifyOutbox], now: datetime) -> tuple[list[NotifyOutbox], str, bool]:
    """Sends one email with these rows (all for the same user): (rows out of attempts, error, server down)."""
    target = rows[0].target
    uid = validate.plain_id(target)
    user = db.get(User, uid) if uid is not None else None
    if user is None or not user.active or not (user.email or "").strip():
        for r in rows:   # nobody to write to any more: nothing to retry or report
            r.status, r.next_try_at = "failed", None
        db.commit()
        return [], ("", ""), False
    lang = user_language(user)
    subject, body = notify_format.digest(rows, lang)
    try:
        mailer.send(user.email, subject, body, lang)
    except Exception as exc:
        reason = _mail_reason(exc)
        log.warning("Notification email to user %s not sent: %s", user.id, ": ".join(p for p in reason if p))
        gone = _failed_attempt(rows, now, EMAIL_ATTEMPTS)
        db.commit()
        return gone, reason, _server_down(exc)
    _sent(rows, now)
    db.commit()
    return [], ("", ""), False


def flush_email(db: Session, now: datetime) -> None:
    """Sends the email rows: a summary per user at every interval, priority rows right away (one email
    each). Without outgoing email set up the rows wait, with no attempts counted."""
    if not get_settings().mail_configured:
        return
    gone: list[NotifyOutbox] = []
    reason = ("", "")
    batches = [[r] for r in _ready(db, "email", now, True)]
    if _due(db, LAST_DIGEST, _email_interval(db), now):
        batches += list(_by_target(_ready(db, "email", now, False)).values())
    for i, rows in enumerate(batches):
        lost, err, down = _mail(db, rows, now)
        if lost:
            gone += lost
            reason = err
        if down:
            # a dead server would make every other email wait for its own timeout: the rest counts as a
            # failed attempt and waits for the next round
            rest = [r for later in batches[i + 1:] for r in later]
            if rest:
                log.warning("Mail server unavailable: %d other notification emails wait for the next round",
                            len(batches) - i - 1)
                gone += _failed_attempt(rest, now, EMAIL_ATTEMPTS)
                reason = err
                db.commit()
            break
    if _worth_reporting(gone, "notify.telegram_failed"):
        events.emit("notify.email_failed", db, **_reason_payload(*reason))
        db.commit()


def prune(db: Session, now: datetime) -> int:
    """Drops every row older than 14 days: sent, failed, and pending ones that could never go out
    (e.g. email not set up), which would be stale news by now anyway."""
    res = db.execute(delete(NotifyOutbox).where(NotifyOutbox.created_at < now - KEEP))
    return res.rowcount or 0


def run_once(now: datetime) -> None:
    """One round of both channels, with its own database session."""
    db = SessionLocal()
    try:
        for flush in (flush_telegram, flush_email):
            try:
                flush(db, now)
            except Exception:
                log.exception("sending the %s notifications failed", flush.__name__.removeprefix("flush_"))
                db.rollback()
    finally:
        db.close()


# ---------------------------------------------------------------- the loop

_loop: asyncio.AbstractEventLoop | None = None
_event: asyncio.Event | None = None


def _attach() -> None:
    global _loop, _event
    _loop, _event = asyncio.get_running_loop(), asyncio.Event()


def _detach() -> None:
    global _loop, _event
    _loop = _event = None


def wake() -> None:
    """Tells the loop there is something new in the queue. Safe from any thread, from sync endpoints and
    with no loop running; never raises."""
    loop, ev = _loop, _event
    if loop is None or ev is None:
        return
    try:
        loop.call_soon_threadsafe(ev.set)
    except Exception:   # the loop is closed (shutdown)
        pass


async def notify_loop() -> None:
    """Started by the app: a round every minute, or a moment after something is queued."""
    _attach()
    try:
        while True:
            try:
                await asyncio.wait_for(_event.wait(), TICK)
            except TimeoutError:
                pass
            else:
                await asyncio.sleep(COALESCE)
            _event.clear()
            try:
                await asyncio.to_thread(run_once, utcnow())
            except Exception:   # never let one bad round stop the sending for good
                log.exception("notification round failed")
    finally:
        _detach()


def log_if_crashed(task: asyncio.Task) -> None:
    """Done-callback for the background tasks: a task that ends with an error says so in the log."""
    if not task.cancelled() and task.exception() is not None:
        log.error("background task %s stopped", task.get_name(), exc_info=task.exception())
