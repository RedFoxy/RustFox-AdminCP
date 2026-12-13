"""Notification rules and routing: which groups an event concerns, which rule each of them applies
and, from that, who gets an email and which Telegram chats get a message (see the notifications spec,
"Instradamento")."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import settings_store
from .accounts import can_use_account
from .config import get_settings
from .events import CATALOG, EventDef
from .groups import direct_groups_stmt
from .models import Device, Group, GroupInclude, NotifyRule, User, UserGroup, UserNotifyOptout

TELEGRAM_TOKEN = "notify.telegram_token"
TELEGRAM_CHAT = "notify.telegram_chat"
UPDATE_EVENT = "admincp.update_available"


class Rule(NamedTuple):
    email: bool
    telegram: bool
    forced: bool   # email only: the recipients can't switch it off


OFF = Rule(False, False, False)

SourceKey = tuple[int | None, int | None]   # (via_group_id, target_group_id); via None = general rules


@dataclass
class Routing:
    emails: dict[int, set[SourceKey]] = field(default_factory=dict)   # user id -> the sources sending the event
    chats: set[str] = field(default_factory=set)


def telegram_settings(db: Session) -> tuple[str, str]:
    """The bot token and the general chat ("" when not set)."""
    return (settings_store.get_value(db, TELEGRAM_TOKEN).strip(),
            settings_store.get_value(db, TELEGRAM_CHAT).strip())


def _stored_rule(db: Session, group_id: int | None, event: str) -> Rule:
    where = NotifyRule.group_id.is_(None) if group_id is None else NotifyRule.group_id == group_id
    row = db.scalar(select(NotifyRule).where(where, NotifyRule.event == event))
    return Rule(bool(row.email), bool(row.telegram), bool(row.forced)) if row else OFF


def rule_for(db: Session, group: Group | None, event: str) -> Rule | None:
    """The rule a group applies to an event: None when the group's section is off.
    group=None gives the general rule (all off until an admin sets it)."""
    ev = CATALOG[event]
    if group is None:
        return _stored_rule(db, None, event)
    mode = group.notify_server if ev.section == "server" else group.notify_device
    if mode == "general":
        return _stored_rule(db, None, event)
    if mode == "custom":
        return _stored_rule(db, group.id, event)
    return None


def _with_included(db: Session, base: set[int], target: int | None) -> list[tuple[Group, int | None]]:
    """The base groups (by name) followed by the groups they include (by name), each once."""
    if not base:
        return []
    included = set(db.scalars(select(GroupInclude.included_group_id).where(GroupInclude.group_id.in_(base))))
    first = list(db.scalars(select(Group).where(Group.id.in_(base)).order_by(Group.name)))
    then = list(db.scalars(select(Group).where(Group.id.in_(included - base)).order_by(Group.name)))
    return [(g, target) for g in first + then]


def _recipients(db: Session, ev: EventDef, data: dict) -> tuple[list[tuple[Group, int | None]], int | None]:
    """The recipient groups with their target, and the device's group (the target of the admins' sources)."""
    if ev.section == "server":
        return [(g, None) for g in db.scalars(select(Group).order_by(Group.name))], None
    if ev.subject == "user":
        user = db.scalar(select(User).where(User.username == str(data.get("username") or "")))
        if user is None:
            return [], None
        return _with_included(db, set(db.scalars(direct_groups_stmt(user.id))), None), None
    dev = db.scalar(select(Device).where(Device.rd_id == str(data.get("rd_id") or "")))
    if dev is None:
        return [], None
    if dev.group_id is not None:
        # the device's group and the groups it includes (its technicians), never the others that see it
        return _with_included(db, {dev.group_id}, dev.group_id), dev.group_id
    if dev.user_id is not None:
        # personal device: the owner's groups sharing their members' devices, and their technicians
        sharing = set(db.scalars(select(Group.id).where(Group.id.in_(direct_groups_stmt(dev.user_id)),
                                                        Group.share_member_devices.is_(True))))
        return _with_included(db, sharing, None), None
    unassigned = db.scalars(select(Group).where(Group.sees_unassigned.is_(True)).order_by(Group.name))
    return [(g, None) for g in unassigned], None


def recipient_groups(db: Session, event: str, data: dict) -> list[tuple[Group, int | None]]:
    """(group that receives, target_group_id = the device's group or None) for an event."""
    return _recipients(db, CATALOG[event], data)[0]


def _usable(user: User) -> bool:
    return bool(user.active and can_use_account(user) and (user.email or "").strip())


def route(db: Session, event: str, data: dict) -> Routing:
    """Who gets the event: emails per user (with the sources, for the profile opt-outs) and Telegram chats.
    Raises KeyError for an event that is not in the catalog."""
    ev = CATALOG[event]
    token, general_chat = telegram_settings(db)
    # no bot token or no outgoing email, no rows for that channel: they could never be sent
    use_email = "email" in ev.channels and get_settings().mail_configured
    use_telegram = "telegram" in ev.channels and bool(token)
    pairs, admin_target = _recipients(db, ev, data)
    optouts = set(db.execute(select(UserNotifyOptout.user_id, UserNotifyOptout.via_group_id,
                                    UserNotifyOptout.target_group_id).where(UserNotifyOptout.event == event)))
    out = Routing()

    def add(user: User, via: int | None, target: int | None, forced: bool) -> None:
        if not _usable(user) or (not forced and (user.id, via, target) in optouts):
            return
        out.emails.setdefault(user.id, set()).add((via, target))

    for group, target in pairs:
        rule = rule_for(db, group, event)
        if rule is None:
            continue
        if use_email and rule.email:
            members = db.scalars(select(User).join(UserGroup, UserGroup.user_id == User.id)
                                 .where(UserGroup.group_id == group.id))
            for user in members:
                add(user, group.id, target, rule.forced)
        if use_telegram and rule.telegram:
            chat = (group.telegram_chat or "").strip() or general_chat
            if chat:
                out.chats.add(chat)

    general = rule_for(db, None, event)
    if use_telegram and general.telegram and general_chat:
        out.chats.add(general_chat)
    if use_email:
        for admin in db.scalars(select(User).where(User.is_admin.is_(True))):
            if general.email:
                add(admin, None, admin_target, general.forced)
            if admin.notify_all:   # everything, and it can't be switched off from the profile
                add(admin, None, admin_target, True)
    if event == UPDATE_EVENT:
        # a fixed notice: every administrator and the general chat, whatever the rules and opt-outs say
        if use_email:
            for admin in db.scalars(select(User).where(User.is_admin.is_(True))):
                add(admin, None, admin_target, True)
        if use_telegram and general_chat:
            out.chats.add(general_chat)
    return out


class Source(NamedTuple):
    """One line of the profile: an event a group (or the general rules) sends to the user for email."""
    via_group_id: int | None
    via_name: str
    target_group_id: int | None
    target_name: str
    event: str
    forced: bool
    enabled: bool


def user_email_sources(db: Session, user: User) -> list[Source]:
    """The sources route() can use to email this user, in the profile's order: one block per direct group
    (by name), then the administrators' general rules. Device events are listed for the group itself, for
    every client group including it, and for personal or unassigned devices (target None)."""
    optouts = set(db.execute(select(UserNotifyOptout.via_group_id, UserNotifyOptout.target_group_id,
                                    UserNotifyOptout.event).where(UserNotifyOptout.user_id == user.id)))
    names = {g.id: g.name for g in db.scalars(select(Group))}
    out: list[Source] = []

    def add(via: Group | None, target: int | None, event: str, forced: bool) -> None:
        via_id = via.id if via else None
        out.append(Source(via_id, via.name if via else "", target, names.get(target, ""), event, forced,
                          forced or (via_id, target, event) not in optouts))

    events = [e for e in CATALOG.values() if "email" in e.channels]
    for group in db.scalars(select(Group).where(Group.id.in_(direct_groups_stmt(user.id))).order_by(Group.name)):
        clients = db.scalars(select(Group.id).join(GroupInclude, GroupInclude.group_id == Group.id)
                             .where(GroupInclude.included_group_id == group.id).order_by(Group.name)).all()
        for ev in events:
            rule = rule_for(db, group, ev.name)
            if rule is None or not rule.email:
                continue
            targets = [None, group.id, *clients] if ev.section == "device" and ev.subject == "device" else [None]
            for target in targets:
                add(group, target, ev.name, rule.forced)
    if user.is_admin:
        everyone = [g.id for g in db.scalars(select(Group).order_by(Group.name))]
        for ev in events:
            rule = rule_for(db, None, ev.name)
            if rule.email:
                # route() gives the admins the device's group as target
                for target in [None, *everyone] if ev.subject == "device" else [None]:
                    add(None, target, ev.name, rule.forced)
    return out
