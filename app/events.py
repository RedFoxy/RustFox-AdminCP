"""Notification events: the catalog of every event the panel can send, and emit(), which queues the
notifications (NotifyOutbox rows) for whoever the rules say should get them."""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Literal

from sqlalchemy.orm import Session

from .i18n import N_

log = logging.getLogger("rustfox.events")

BOTH = frozenset({"email", "telegram"})


@dataclass(frozen=True)
class EventDef:
    name: str
    section: Literal["server", "device"]       # "Server notifications" or "Device notifications"
    label: str                                 # N_() text, translated when shown
    subject: Literal["device", "user", None]   # where the recipient groups come from (device section only)
    channels: frozenset[str] = field(default=BOTH)


def _device(name: str, label: str) -> EventDef:
    return EventDef(name, "device", label, "device")


def _user(name: str, label: str) -> EventDef:
    return EventDef(name, "device", label, "user")


def _server(name: str, label: str, channels: frozenset[str] = BOTH) -> EventDef:
    return EventDef(name, "server", label, None, channels)


CATALOG: dict[str, EventDef] = {e.name: e for e in (
    _device("device.new", N_("New device")),
    _device("device.assigned", N_("Device assigned")),
    _device("device.alarm", N_("Device alarm")),
    _device("device.connection", N_("Remote connection to a device")),
    _user("user.login_failed", N_("Failed sign-in by a user")),
    _user("user.locked", N_("User locked out")),
    _server("security.login_failed_unknown", N_("Failed sign-in with an unknown username")),
    _server("security.bad_request", N_("Malformed request or invalid token")),
    _server("security.download_code_failed", N_("Wrong code on the download page")),
    _server("security.ip_blocked", N_("Address blocked")),
    _server("security.new_admin", N_("New administrator")),
    _server("settings.changed", N_("Settings changed")),
    _server("api.device_rejected", N_("Device registration refused")),
    _server("api.uuid_mismatch", N_("Device reported a different UUID")),
    _server("clients.official_available", N_("New official client available")),
    _server("clients.official_fetched", N_("Official client downloaded")),
    _server("clients.official_failed", N_("Official client download failed")),
    _server("clients.uploaded", N_("Client file uploaded")),
    _server("clients.published", N_("Client version published")),
    _server("clients.deleted", N_("Client version or file deleted")),
    _server("clients.update_key_rotated", N_("Update key regenerated")),
    _server("delivery.test_failed", N_("Delivery test failed")),
    _server("admincp.update_available", N_("New RustFox AdminCP version available")),
    # a failed channel is reported on the other one
    _server("notify.email_failed", N_("Email summary not sent"), frozenset({"telegram"})),
    _server("notify.telegram_failed", N_("Telegram message not sent"), frozenset({"email"})),
)}


def wake() -> None:
    """Tells the sender (notify_send) there is something new in the queue. Never raises."""
    try:
        from . import notify_send
        notify_send.wake()
    except Exception:
        log.debug("could not wake the notification sender", exc_info=True)


def _source_key(src: tuple[int | None, int | None]) -> tuple:
    via, target = src
    return (via is None, via or 0, target or 0)   # a group source first, lowest ids first


def _enqueue(db: Session, name: str, data: dict) -> None:
    from . import notify_rules
    from .db import utcnow
    from .models import NotifyOutbox
    routing = notify_rules.route(db, name, data)
    now = utcnow()
    payload = json.dumps({**data, "at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}, ensure_ascii=False, default=str)
    for user_id in sorted(routing.emails):
        via, target = min(routing.emails[user_id], key=_source_key)
        db.add(NotifyOutbox(event=name, created_at=now, payload=payload, channel="email", target=str(user_id),
                            via_group_id=via, target_group_id=target))
    for chat in sorted(routing.chats):
        db.add(NotifyOutbox(event=name, created_at=now, payload=payload, channel="telegram", target=chat))


def emit(name: str, db: Session | None = None, **data) -> None:
    """Queues the notifications for an event. With `db` the rows join the caller's transaction (the caller
    commits); without it they get their own. A routing or database error is logged and never reaches the
    caller. An event that is not in the catalog is a programming error: KeyError."""
    CATALOG[name]
    log.info("%s %s", name, data)
    own = db is None
    try:
        try:
            if own:
                from .db import SessionLocal
                db = SessionLocal()
            with db.begin_nested():
                _enqueue(db, name, data)
            if own:
                db.commit()
        except Exception:
            log.exception("could not queue the notifications for %s", name)
            return
        wake()
    finally:
        if own and db is not None:
            db.close()
