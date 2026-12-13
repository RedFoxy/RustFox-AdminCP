"""Turns queued notifications into text: one block per event type (in catalog order), bursts grouped by IP
address with a count, Telegram messages split under the size limit and the email digest."""
from __future__ import annotations

import html
import json
from collections import Counter
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import object_session

from .events import CATALOG
from .i18n import N_, translator
from .models import Group, NotifyOutbox

ANNOUNCEMENT = "admin.announcement"   # a manual message: the administrator's subject and text, as written
TOP = 10              # addresses or details listed per event type
TELEGRAM_LIMIT = 4096
SEPARATOR = "\n\n"
ELLIPSIS = "…"
_ORDER = {name: i for i, name in enumerate(CATALOG)}
_HIDDEN = {"at", "ip"}   # shown elsewhere (the IP) or not useful in a summary (the time)
_DEVICE_NAME = ("rd_id", "hostname", "alias")   # first on a device line, so it says which device
LINE_MAX = 300           # characters of a detail or address: a block never needs cutting mid-line
# events about a source address: a burst is grouped by IP; the others list what happened
_BY_IP_PREFIXES = ("security.", "api.")
_BY_IP_EVENTS = {"user.login_failed", "user.locked"}


# Event payloads carry a stable reason code (plus an optional technical detail: an exception class, an HTTP
# status); it is turned into text here, in the language of the message.
REASON_LABELS = {
    "github_unreachable": N_("GitHub not reachable"),
    "github_http": N_("GitHub answered with an error"),
    "github_invalid_data": N_("GitHub answered with invalid data"),
    "bad_signature": N_("The release signature is not valid"),
    "version_mismatch": N_("The release doesn't match the announced version"),
    "file_mismatch": N_("A downloaded file doesn't match its size or checksum"),
    "test_failed": N_("The test failed"),
    "test_unreachable": N_("The panel couldn't reach itself"),
    "test_status": N_("The test file request failed"),
    "test_content": N_("The proxy didn't deliver the test file correctly"),
    "telegram_refused": N_("Telegram refused the message"),
    "telegram_unreachable": N_("Telegram could not be reached"),
    "telegram_rate_limited": N_("Telegram asked to slow down (seconds to wait)"),
    "telegram_error": N_("Telegram message could not be sent"),
    "smtp_send_failed": N_("The mail server refused or dropped the message"),
    "gmail_send_failed": N_("Sending through Gmail failed"),
    "gmail_token_missing": N_("The Gmail token is missing"),
    "gmail_token_refused": N_("Google refused the Gmail token"),
    "gmail_refused": N_("Gmail refused the message"),
    "invalid_address": N_("The email address is not valid"),
    "invalid_subject": N_("The email subject is not valid"),
    "smtp_unencrypted": N_("Unencrypted SMTP is not allowed for this server"),
    "smtp_no_starttls": N_("The mail server doesn't offer STARTTLS"),
    "not_set_up": N_("Outgoing email is not set up"),
    "email_error": N_("The email could not be sent"),
    "bad_credentials": N_("Wrong username or password"),
    "disabled": N_("Account disabled"),
    "locked": N_("Account locked"),
    "totp": N_("Wrong or missing two-factor code"),
    "token": N_("Invalid token"),
    "body": N_("Invalid request body"),
}


def reason_text(code, detail, _) -> str:
    """"Reason: detail" in the message language; an unknown code gives a neutral text with the code."""
    code = _value(code)
    label = _(REASON_LABELS[code]) if code in REASON_LABELS else _("Unknown reason ({reason})", reason=code)
    detail = _value(detail or "")
    return f"{label}: {detail}" if detail else label


def by_ip(event: str) -> bool:
    return event.startswith(_BY_IP_PREFIXES) or event in _BY_IP_EVENTS


_WITH_USERS = _BY_IP_EVENTS | {"security.login_failed_unknown"}   # grouped by IP, plus a separate list of users


def _payload(row: NotifyOutbox) -> dict:
    try:
        data = json.loads(row.payload or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _value(v) -> str:
    if isinstance(v, (list, tuple)):
        return ", ".join(_value(x) for x in v)
    if isinstance(v, dict):
        return ", ".join(f"{k}: {_value(x)}" for k, x in v.items())
    return " ".join(str(v).split())   # no line breaks inside a line


def _cap(text: str) -> str:
    return text if len(text) <= LINE_MAX else text[:LINE_MAX - 1] + ELLIPSIS


def _detail(data: dict, device: bool = False, _=None) -> str:
    """The payload values on one line. A device line starts with the device's ID and name and ends with
    its address."""
    keys = [k for k in data if k not in _HIDDEN]
    if device:
        keys = [k for k in _DEVICE_NAME if k in data] + [k for k in keys if k not in _DEVICE_NAME] + ["ip"]
    if "reason" in data and _ is not None:   # a reason code (and its detail) becomes text in this language
        keys = [k for k in keys if k != "detail"]
        return _cap(" · ".join(s for s in (reason_text(data["reason"], data.get("detail"), _) if k == "reason"
                                           else _value(data.get(k, "")) for k in keys) if s))
    return _cap(" · ".join(s for s in (_value(data.get(k, "")) for k in keys) if s))


BAN = "security.ip_blocked"


def _duration(minutes: int, _) -> str:
    if minutes and minutes % 1440 == 0:
        n = minutes // 1440
        return _("1 day") if n == 1 else _("{n} days", n=n)
    if minutes and minutes % 60 == 0:
        n = minutes // 60
        return _("1 hour") if n == 1 else _("{n} hours", n=n)
    return _("1 minute") if minutes == 1 else _("{n} minutes", n=minutes)


def _ban_line(data: dict, _) -> str:
    """"203.0.113.7: banned for 1 hour after 10 failed attempts (RustDesk client sign-in)"."""
    from .ipguard import REASON_LABELS
    try:
        minutes, attempts = int(data.get("minutes") or 0), int(data.get("attempts") or 0)
    except (TypeError, ValueError):
        minutes, attempts = 0, 0
    reasons = data.get("reasons") or []
    reasons = [reasons] if isinstance(reasons, str) else reasons if isinstance(reasons, list) else []
    why = ", ".join(_(REASON_LABELS[r]) if r in REASON_LABELS else _value(r) for r in reasons)
    text = (_("{ip}: long ban of {time} (banned several times lately), after {n} failed attempts ({why})",
              ip=_value(data.get("ip") or ""), time=_duration(minutes, _), n=attempts, why=why)
            if data.get("long") else
            _("{ip}: banned for {time} after {n} failed attempts ({why})",
              ip=_value(data.get("ip") or ""), time=_duration(minutes, _), n=attempts, why=why))
    return _cap(text)


def _ranked(keys: Iterable[str]) -> list[tuple[str, int]]:
    """(key, count), most frequent first; ties keep the order they arrived in."""
    counts = Counter(keys)
    return sorted(counts.items(), key=lambda kv: -kv[1])   # Counter keeps insertion order, sorted is stable


def _blocks(rows: list[NotifyOutbox], lang: str, html_out: bool) -> list[tuple[str, list[NotifyOutbox]]]:
    """(text, rows it covers) per event type, in catalog order."""
    _ = translator(lang)
    esc = html.escape if html_out else (lambda s: s)
    by_event: dict[str, list[NotifyOutbox]] = {}
    for r in rows:
        by_event.setdefault(r.event, []).append(r)
    out = []
    for r in by_event.pop(ANNOUNCEMENT, []):   # each announcement is its own block: subject, then text
        data = _payload(r)
        head, text = str(data.get("subject") or ""), str(data.get("body") or "")
        out.append((f"<b>{esc(head)}</b>\n\n{esc(text)}" if html_out else f"{head}\n\n{text}", [r]))
    for event in sorted(by_event, key=lambda e: (_ORDER.get(e, len(_ORDER)), e)):
        group = by_event[event]
        ev = CATALOG.get(event)
        label = esc(_(ev.label) if ev else event)
        lines = [f"<b>{label}</b>" if html_out else f"{label}:"]
        datas = [_payload(r) for r in group]
        if event == BAN:   # one line per ban: how long, why
            lines += [f"• {esc(_ban_line(d, _))}" for d in datas[:TOP]]
            if len(datas) > TOP:
                lines.append(_("and {n} more addresses", n=len(datas) - TOP))
            out.append(("\n".join(lines), group))
            continue
        grouped = by_ip(event)
        with_ip = [d for d in datas if grouped and str(d.get("ip") or "").strip()]
        without_ip = [d for d in datas if not (grouped and str(d.get("ip") or "").strip())]
        if with_ip:
            ranked = _ranked(_cap(_value(d["ip"])) for d in with_ip)
            lines += [f"• {esc(ip)} ({n})" for ip, n in ranked[:TOP]]
            if len(ranked) > TOP:
                lines.append(_("and {n} more addresses", n=len(ranked) - TOP))
        if event in _WITH_USERS:
            users = _ranked(_cap(_value(d.get("username") or "")) for d in datas if _value(d.get("username") or ""))
            if users:
                text = ", ".join(f"{esc(u)} ({n})" for u, n in users[:TOP])
                if len(users) > TOP:
                    text += " " + _("and {n} more", n=len(users) - TOP)
                lines.append(_("Users: {list}", list=text))
        if without_ip:
            ranked = _ranked(_detail(d, event.startswith("device."), _) for d in without_ip)
            for detail, n in ranked[:TOP]:
                text = esc(detail) if detail else "—"
                lines.append(f"• {text} ({n})" if n > 1 else f"• {text}")
            if len(ranked) > TOP:
                lines.append(_("and {n} more", n=len(ranked) - TOP))
        out.append(("\n".join(lines), group))
    return out


def summarize(rows: list[NotifyOutbox], lang: str, html: bool = True) -> list[str]:
    """One block of text per event type, in catalog order. HTML (escaped, for Telegram) or plain text."""
    return [text for text, _rows in _blocks(rows, lang, html)]


def _truncate(block: str, limit: int) -> str:
    """Cuts a block that alone is longer than the limit: at the end of a line when possible, never inside
    an HTML entity or tag."""
    room = limit - len(ELLIPSIS)
    cut = block[:room]
    nl = cut.rfind("\n")
    if nl > 0:
        cut = cut[:nl + 1]
    else:
        amp, lt = cut.rfind("&"), cut.rfind("<")
        if amp > cut.rfind(";"):
            cut = cut[:amp]
        if lt > cut.rfind(">"):
            cut = cut[:lt]
    return cut + ELLIPSIS


def _pack(sizes: list[int], limit: int) -> list[list[int]]:
    """Indexes of the blocks that go together in each message."""
    groups: list[list[int]] = []
    length = 0
    for i, size in enumerate(sizes):
        if groups and length + len(SEPARATOR) + size <= limit:
            groups[-1].append(i)
            length += len(SEPARATOR) + size
        else:
            groups.append([i])
            length = size
    return groups


def split_messages(blocks: list[str], limit: int = TELEGRAM_LIMIT) -> list[str]:
    """Joins the blocks into messages of at most `limit` characters, splitting only between blocks."""
    blocks = [b if len(b) <= limit else _truncate(b, limit) for b in blocks]
    return [SEPARATOR.join(blocks[i] for i in g) for g in _pack([len(b) for b in blocks], limit)]


def telegram_messages(rows: list[NotifyOutbox], lang: str) -> list[tuple[str, list[NotifyOutbox]]]:
    """(message, rows it covers) for one chat."""
    blocks = [(t if len(t) <= TELEGRAM_LIMIT else _truncate(t, TELEGRAM_LIMIT), rs)
              for t, rs in _blocks(rows, lang, True)]
    return [(SEPARATOR.join(blocks[i][0] for i in g), [r for i in g for r in blocks[i][1]])
            for g in _pack([len(t) for t, _rs in blocks], TELEGRAM_LIMIT)]


def _group_names(rows: list[NotifyOutbox]) -> dict[int, str]:
    ids = {r.via_group_id for r in rows if r.via_group_id is not None}
    db = object_session(rows[0]) if rows else None
    if not ids or db is None:
        return {}
    return dict(db.execute(select(Group.id, Group.name).where(Group.id.in_(ids))).all())


def digest(rows: list[NotifyOutbox], lang: str) -> tuple[str, str]:
    """(subject, body) of the email summary: a section per group the notifications come from (by name),
    then the general rules, each grouped like the Telegram messages."""
    _ = translator(lang)
    if len(rows) == 1 and rows[0].event == ANNOUNCEMENT:   # sent alone, as the administrator wrote it
        data = _payload(rows[0])
        return str(data.get("subject") or ""), str(data.get("body") or "") + "\n"
    names = _group_names(rows)
    sections: dict[int | None, list[NotifyOutbox]] = {}
    for r in rows:
        via = r.via_group_id if r.via_group_id in names else None   # a deleted group: general rules
        sections.setdefault(via, []).append(r)
    order = sorted((g for g in sections if g is not None), key=lambda g: (names[g].lower(), g))
    if None in sections:
        order.append(None)
    parts = []
    for via in order:
        title = names[via] if via is not None else _("General rules")
        parts.append(f"{title}\n{'=' * len(title)}\n\n" + SEPARATOR.join(summarize(sections[via], lang, html=False)))
    subject = _("RustFox AdminCP: {n} new notifications", n=len(rows)) if len(rows) != 1 else \
        _("RustFox AdminCP: 1 new notification")
    intro = _("Here is what happened since the last summary.")
    return subject, SEPARATOR.join([intro, *parts]) + "\n"
