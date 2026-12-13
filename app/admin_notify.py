"""Notifications panel (administrators only): Telegram and email settings, the general rules, the
per-group overview, the test message and manual announcements. Also the notification section of a group."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import notify_rules, notify_send, settings_store, validate as v
from .notify_format import ANNOUNCEMENT
from .accounts import can_use_account
from .config import get_settings
from .db import get_db, utcnow
from .events import CATALOG
from .i18n import Text, UserError, default_language, translator
from .models import Group, NotifyOutbox, NotifyRule, User, UserGroup
from .notify_send import wake
from .web import audit, check_csrf, current_user, redirect, render, require_admin

router = APIRouter(prefix="/admin", dependencies=[Depends(check_csrf), Depends(require_admin)])

MODES = ("off", "general", "custom")
SECTIONS = ("server", "device")
CHANNELS = ("email", "telegram", "both")
SUBJECT_MAX, BODY_MAX = 200, 3000


def _events(section: str):
    return [e for e in CATALOG.values() if e.section == section]


def _stored(db: Session, group_id: int | None) -> dict[str, NotifyRule]:
    where = NotifyRule.group_id.is_(None) if group_id is None else NotifyRule.group_id == group_id
    return {r.event: r for r in db.scalars(select(NotifyRule).where(where))}


def _chat(raw: str) -> str:
    chat = v.telegram_chat(raw)
    if chat is None:
        raise UserError("The Telegram chat must be a number (it can be negative) or a name starting with @.")
    return chat


def save_rules(db: Session, group_id: int | None, form, sections=SECTIONS) -> None:
    """Stores the rule checkboxes of the given sections. With email not set up the email boxes are
    disabled (not sent), so the stored email values are kept."""
    mail_ok = get_settings().mail_configured
    stored = _stored(db, group_id)
    for section in sections:
        for ev in _events(section):
            row = stored.get(ev.name)
            email = forced = None
            if mail_ok:
                email = "email" in ev.channels and bool(form.get(f"r.{ev.name}.email"))
                forced = email and bool(form.get(f"r.{ev.name}.forced"))
            telegram = "telegram" in ev.channels and bool(form.get(f"r.{ev.name}.telegram"))
            if row is None:
                if not (email or forced or telegram):
                    continue   # nothing switched on: no row needed
                row = NotifyRule(group_id=group_id, event=ev.name, email=False, telegram=False, forced=False)
                db.add(row)
            if mail_ok:
                row.email, row.forced = email, forced
            row.telegram = telegram
    db.flush()


def rules_context(db: Session, group_id: int | None) -> dict:
    return {"sections": {s: _events(s) for s in SECTIONS}, "rules": _stored(db, group_id),
            "mail_ok": get_settings().mail_configured}


def group_context(db: Session, g: Group) -> dict:
    """What group.html needs for its notifications section."""
    return {"n_ctx": rules_context(db, g.id), "n_modes": MODES}


def _page(request: Request, db: Session, error=None, status: int = 200, **extra):
    token, chat = notify_rules.telegram_settings(db)
    groups = db.scalars(select(Group).order_by(Group.name)).all()
    interval = notify_send._email_interval(db)
    return render(request, "notifications.html", {
        "token_set": bool(token), "chat": chat, "groups": groups, "error": error,
        "interval": int(interval.total_seconds() // 60), "intervals": notify_send.EMAIL_INTERVALS,
        "n_ctx": rules_context(db, None), **extra}, status)


@router.get("/notifications")
def notifications(request: Request, db: Session = Depends(get_db)):
    return _page(request, db)


@router.post("/notifications/telegram")
def telegram_save(request: Request, token: v.Line[256] = "", chat: v.Line[128] = "",
                  clear_token: str = Form(""), db: Session = Depends(get_db)):
    try:
        chat = _chat(chat)
    except UserError as e:
        return _page(request, db, e, 400)
    token = token.strip()
    if clear_token:
        settings_store.put_value(db, notify_rules.TELEGRAM_TOKEN, None)
    elif token:
        settings_store.put_value(db, notify_rules.TELEGRAM_TOKEN, token)
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, chat)
    # the token itself never goes in the log
    audit(db, request, current_user(request), "notify_telegram",
          "token " + ("removed" if clear_token else "changed" if token else "kept") + f", chat={chat or '-'}")
    db.commit()
    return redirect("/admin/notifications?m=saved")


@router.post("/notifications/email")
def email_save(request: Request, interval: str = Form(""), db: Session = Depends(get_db)):
    minutes = v.plain_int(interval, 1, max(notify_send.EMAIL_INTERVALS))   # ASCII digits only: "²" is refused
    if minutes not in notify_send.EMAIL_INTERVALS:
        return _page(request, db, Text("Pick one of the intervals in the list."), 400)
    settings_store.put_value(db, notify_send.EMAIL_INTERVAL, str(minutes))
    audit(db, request, current_user(request), "notify_email", f"interval={interval} min")
    db.commit()
    return redirect("/admin/notifications?m=saved")


@router.post("/notifications/rules")
async def rules_save(request: Request, db: Session = Depends(get_db)):
    save_rules(db, None, await request.form())
    audit(db, request, current_user(request), "notify_rules", "general")
    db.commit()
    return redirect("/admin/notifications?m=saved")


@router.post("/notifications/test")
def test_message(request: Request, chat: v.Line[20] = "general", db: Session = Depends(get_db)):
    token, general = notify_rules.telegram_settings(db)
    target = general
    if chat != "general":
        gid = v.plain_id(chat)
        if gid is None:
            raise v.Invalid(Text("Pick the general chat or a group from the list."))
        g = db.get(Group, gid)
        if g is None:
            raise HTTPException(404, "Not found")
        target = (g.telegram_chat or "").strip() or general
    if not token:
        return _page(request, db, Text("Set the bot token first."), 400)
    if not target:
        return _page(request, db, Text("There is no chat to write to: set the general chat or the group's chat."), 400)
    audit(db, request, current_user(request), "notify_test", f"chat={target}")   # where it went, never the token
    db.commit()
    _ = translator(default_language())   # the chat is shared: the site's language
    try:
        notify_send.telegram_send(token, target, _("RustFox AdminCP: test message"))
    except notify_send.TelegramError as e:
        return _page(request, db, Text("Telegram did not take the test message: {reason}",
                                       reason=notify_send.redact(str(e), token)), 200)
    except Exception as e:   # never show anything that could carry the token
        return _page(request, db, Text("Telegram did not take the test message: {reason}",
                                       reason=notify_send.redact(e.__class__.__name__, token)), 200)
    return _page(request, db, None, 200, msg=Text("Test message sent to the chat {chat}.", chat=target))


def _usable(user: User) -> bool:
    return bool(user.active and can_use_account(user) and (user.email or "").strip())


@router.post("/notifications/broadcast")
def broadcast(request: Request, subject: v.Line[SUBJECT_MAX] = "", body: v.Block[BODY_MAX] = "",
              channel: v.Line[10] = "both", target: list[str] = Form([]), db: Session = Depends(get_db)):
    subject, body = " ".join(subject.split()), v.block(body, BODY_MAX) or ""
    keep = {"form": {"subject": subject, "body": body, "channel": channel, "target": target}}
    if not subject or not body or v.one_of(channel, CHANNELS) is None:
        return _page(request, db, Text("Write a subject and a message, and pick a channel."), 400, **keep)
    token, general = notify_rules.telegram_settings(db)
    if "all" in target:
        groups, everyone = [], True
    else:
        ids = v.ids(target) or set()
        groups = list(db.scalars(select(Group).where(Group.id.in_(ids)).order_by(Group.name))) if ids else []
        if len(groups) != len(ids) or not groups:
            return _page(request, db, Text("Pick who should get the message."), 400, **keep)
        everyone = False
    payload = json.dumps({"subject": subject, "body": body, "at": utcnow().isoformat()})
    rows: list[NotifyOutbox] = []
    mail_skipped = channel in ("email", "both") and not get_settings().mail_configured
    if channel in ("email", "both") and not mail_skipped:
        if everyone:
            users = db.scalars(select(User).order_by(User.id))
        else:
            users = db.scalars(select(User).join(UserGroup, UserGroup.user_id == User.id)
                               .where(UserGroup.group_id.in_([g.id for g in groups])).order_by(User.id))
        seen: set[int] = set()
        for u in users:
            if u.id not in seen and _usable(u):
                seen.add(u.id)
                rows.append(NotifyOutbox(event=ANNOUNCEMENT, payload=payload, channel="email", target=str(u.id),
                                         priority=True))
    if channel in ("telegram", "both") and token:   # without a bot token the rows could never go out
        chats = {general} if everyone else {(g.telegram_chat or "").strip() or general for g in groups}
        rows += [NotifyOutbox(event=ANNOUNCEMENT, payload=payload, channel="telegram", target=c, priority=True)
                 for c in sorted(chats) if c]
    if not rows and channel == "email" and mail_skipped:
        return _page(request, db, Text("Outgoing email isn't set up, so the message can't be sent by email. "
                                       "Set it up in Settings or choose Telegram."), 400, **keep)
    if not rows:
        return _page(request, db, Text("Nobody can get this message: check the recipients, the chats and "
                                       "whether email and Telegram are set up."), 400, **keep)
    db.add_all(rows)
    audit(db, request, current_user(request), "notify_broadcast", subject)   # the text itself stays out of the log
    db.commit()
    wake()
    return redirect("/admin/notifications?m=" + ("broadcast_no_email" if mail_skipped else "broadcast_queued"))


@router.post("/groups/{gid}/notifications")
async def group_notifications(request: Request, gid: v.Id, db: Session = Depends(get_db)):
    g = db.get(Group, gid)
    if g is None:
        raise HTTPException(404, "Not found")
    form = await request.form()
    modes = {s: str(form.get(f"notify_{s}", "")) for s in SECTIONS}
    try:
        chat = _chat(str(form.get("telegram_chat", "")))
        if any(v.one_of(m, MODES) is None for m in modes.values()):
            raise UserError("Pick off, general rules or custom rules for each section.")
    except UserError as e:
        from .admin_pages import _group_page
        return _group_page(request, db, g, 400, e)
    g.telegram_chat = chat
    g.notify_server, g.notify_device = modes["server"], modes["device"]
    save_rules(db, g.id, form, [s for s in SECTIONS if modes[s] == "custom"])
    audit(db, request, current_user(request), "group_notifications",
          f"{g.name}: server={modes['server']} device={modes['device']} chat={chat or '-'}")
    db.commit()
    return redirect(f"/admin/groups/{gid}?m=saved")
