from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base, utcnow


class Group(Base):
    """User group: members see the devices assigned to it; the personal devices of the other members
    only when share_member_devices is on."""
    __tablename__ = "groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    note: Mapped[str] = mapped_column(String(255), default="")
    # members also see the personal devices of the other direct members
    share_member_devices: Mapped[bool] = mapped_column(Boolean, default=False)
    # members can see the devices that belong to nobody ("Unassigned")
    sees_unassigned: Mapped[bool] = mapped_column(Boolean, default=False)
    # each notification section: "off" | "general" (the general rules) | "custom" (the group's own rules)
    notify_server: Mapped[str] = mapped_column(String(8), default="off")
    notify_device: Mapped[str] = mapped_column(String(8), default="off")
    telegram_chat: Mapped[str] = mapped_column(String(64), default="")   # "" = the general chat
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    users: Mapped[list[User]] = relationship(back_populates="group", foreign_keys="User.group_id")


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    email: Mapped[str] = mapped_column(String(255), default="")
    note: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="SET NULL"))  # legacy, unused
    # the group the user is listed under (always one of the user's groups, or None)
    primary_group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="SET NULL"))

    totp_secret: Mapped[str | None] = mapped_column(String(64))
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)  # prevents code reuse

    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    client_failed_count: Mapped[int] = mapped_column(Integer, default=0)
    client_locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)  # at the next panel sign-in
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime)
    pending_email: Mapped[str] = mapped_column(String(255), default="")      # new address waiting for confirmation
    # first administrator, admins created from the shell and users that existed before email verification:
    # they can sign in even without a verified address
    verification_exempt: Mapped[bool] = mapped_column(Boolean, default=False)
    language: Mapped[str] = mapped_column(String(8), default="")   # "" = site default language
    # administrators only: every event of the catalog by email, whatever the rules and the profile say
    notify_all: Mapped[bool] = mapped_column(Boolean, default=False)

    group: Mapped[Group | None] = relationship(back_populates="users", foreign_keys=[group_id])
    # read-only: change memberships through app.groups.set_user_groups
    groups: Mapped[list[Group]] = relationship(
        secondary="user_groups", order_by="Group.name", viewonly=True)


class Device(Base):
    """A RustDesk client seen by the server (via heartbeat / sysinfo / login)."""
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    rd_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    uuid: Mapped[str] = mapped_column(String(128), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os_username: Mapped[str] = mapped_column(String(255), default="")
    os: Mapped[str] = mapped_column(String(255), default="")
    cpu: Mapped[str] = mapped_column(String(255), default="")
    memory: Mapped[str] = mapped_column(String(64), default="")
    version: Mapped[str] = mapped_column(String(32), default="")
    alias: Mapped[str] = mapped_column(String(128), default="")
    note: Mapped[str] = mapped_column(String(255), default="")
    sysinfo_json: Mapped[str] = mapped_column(Text, default="{}")
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="SET NULL"))
    last_ip: Mapped[str] = mapped_column(String(64), default="")
    conns: Mapped[int] = mapped_column(Integer, default=0)
    active_conns: Mapped[str] = mapped_column(Text, default="[]")       # connection ids since the last heartbeat
    pending_disconnect: Mapped[str] = mapped_column(Text, default="[]") # to be closed at the next heartbeat
    first_ip_key: Mapped[str] = mapped_column(String(64), default="", index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime)
    sysinfo_at: Mapped[datetime | None] = mapped_column(DateTime)

    user: Mapped[User | None] = relationship()
    group: Mapped[Group | None] = relationship()


class ClientToken(Base):
    """Access tokens issued to the RustDesk client (only the hash is stored)."""
    __tablename__ = "client_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    rd_id: Mapped[str] = mapped_column(String(64), default="")
    uuid: Mapped[str] = mapped_column(String(128), default="")
    device_name: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)

    user: Mapped[User] = relationship()


class PendingClientLogin(Base):
    """Second step of the client login when the user has 2FA enabled."""
    __tablename__ = "pending_client_logins"
    id: Mapped[int] = mapped_column(primary_key=True)
    secret_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    attempts: Mapped[int] = mapped_column(Integer, default=0)


class AddressBook(Base):
    """Personal address book in the 'legacy' format: one JSON blob per user."""
    __tablename__ = "address_books"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    data: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditConn(Base):
    __tablename__ = "audit_conn"
    id: Mapped[int] = mapped_column(primary_key=True)
    rd_id: Mapped[str] = mapped_column(String(64), index=True)      # controlled device
    conn_id: Mapped[int] = mapped_column(Integer, default=0)
    session_id: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(32), default="")
    peer_id: Mapped[str] = mapped_column(String(64), default="")    # who connects
    peer_name: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    conn_type: Mapped[int] = mapped_column(Integer, default=0)
    auth: Mapped[str] = mapped_column(String(64), default="")
    note: Mapped[str] = mapped_column(String(512), default="")
    nonce: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime)
    raw: Mapped[str] = mapped_column(Text, default="{}")


class AuditFile(Base):
    __tablename__ = "audit_file"
    id: Mapped[int] = mapped_column(primary_key=True)
    rd_id: Mapped[str] = mapped_column(String(64), index=True)
    peer_id: Mapped[str] = mapped_column(String(64), default="")
    path: Mapped[str] = mapped_column(Text, default="")
    is_file: Mapped[bool] = mapped_column(Boolean, default=True)
    direction: Mapped[int] = mapped_column(Integer, default=0)
    info: Mapped[str] = mapped_column(Text, default="")
    nonce: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    raw: Mapped[str] = mapped_column(Text, default="{}")


class AuditAlarm(Base):
    __tablename__ = "audit_alarm"
    id: Mapped[int] = mapped_column(primary_key=True)
    rd_id: Mapped[str] = mapped_column(String(64), index=True)
    alarm_type: Mapped[int] = mapped_column(Integer, default=0)
    info: Mapped[str] = mapped_column(Text, default="")
    nonce: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    raw: Mapped[str] = mapped_column(Text, default="{}")


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    # "totp" = password ok, code missing; "setup" = must set up 2FA; "full" = signed in
    stage: Mapped[str] = mapped_column(String(16))
    csrf_token: Mapped[str] = mapped_column(String(64))
    pending_totp_secret: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    totp_attempts: Mapped[int] = mapped_column(Integer, default=0)

    user: Mapped[User] = relationship()


class IpBan(Base):
    """An address (or network) banned by the built-in protection or by an administrator. One row per ban:
    the rows stay after the ban ends, for the recidive count and the history."""
    __tablename__ = "ip_bans"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip_key: Mapped[str] = mapped_column(String(64), index=True)   # security.ip_key, or the network for a manual ban
    network: Mapped[str] = mapped_column(String(64))
    level: Mapped[str] = mapped_column(String(8))                 # short | long | manual
    reasons: Mapped[str] = mapped_column(String(128), default="")  # comma-separated ipguard.REASONS
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    until: Mapped[datetime] = mapped_column(DateTime)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime)   # lifted by an administrator
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class IpListEntry(Base):
    """Whitelist ("allow": never counted, banned or refused) and blacklist ("deny": always refused)."""
    __tablename__ = "ip_list"
    __table_args__ = (UniqueConstraint("kind", "network"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(8))      # allow | deny
    network: Mapped[str] = mapped_column(String(64))  # normalized (ipguard.parse_network)
    note: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(16))  # admin | client
    username: Mapped[str] = mapped_column(String(64), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    ip_key: Mapped[str] = mapped_column(String(64), default="")
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    # the per-IP limits filter on ip_key and a time window
    __table_args__ = (Index("ix_login_attempts_ipkey_time", "ip_key", "created_at"),)


class AdminLog(Base):
    __tablename__ = "admin_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class EmailToken(Base):
    """Links sent by email (address verification, password reset). Only the hash of the code is stored."""
    __tablename__ = "email_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(16))           # verify | reset
    email: Mapped[str] = mapped_column(String(255), default="")  # address it was sent to
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime)


class AuditNonce(Base):
    """Nonces of audit records already received (the client resends when in doubt)."""
    __tablename__ = "audit_nonces"
    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------- address books (personal and shared)

class AbBook(Base):
    """Address book: personal (one per user) or shared (assigned to users/groups with AbRule)."""
    __tablename__ = "ab_books"
    id: Mapped[int] = mapped_column(primary_key=True)
    guid: Mapped[str] = mapped_column(String(36), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(64), default="")
    note: Mapped[str] = mapped_column(String(255), default="")
    personal: Mapped[bool] = mapped_column(Boolean, default=False)
    # personal: the owner (deleted together with the user, see addressbook.delete_user_books);
    # shared: whoever created it
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    owner: Mapped[User | None] = relationship()


class AbPeer(Base):
    __tablename__ = "ab_peers"
    id: Mapped[int] = mapped_column(primary_key=True)
    book_id: Mapped[int] = mapped_column(ForeignKey("ab_books.id", ondelete="CASCADE"), index=True)
    rd_id: Mapped[str] = mapped_column(String(128))  # RustDesk ID, but also IP or host name
    alias: Mapped[str] = mapped_column(String(128), default="")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    note: Mapped[str] = mapped_column(String(1000), default="")
    hash: Mapped[str] = mapped_column(String(128), default="")       # personal address book only
    password: Mapped[str] = mapped_column(String(128), default="")   # shared address books only
    username: Mapped[str] = mapped_column(String(255), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    platform: Mapped[str] = mapped_column(String(64), default="")
    force_relay: Mapped[bool] = mapped_column(Boolean, default=False)
    rdp_port: Mapped[str] = mapped_column(String(8), default="")
    rdp_username: Mapped[str] = mapped_column(String(128), default="")
    login_name: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    __table_args__ = (Index("ux_ab_peers_book_rd", "book_id", "rd_id", unique=True),)


class AbTag(Base):
    __tablename__ = "ab_tags"
    id: Mapped[int] = mapped_column(primary_key=True)
    book_id: Mapped[int] = mapped_column(ForeignKey("ab_books.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    color: Mapped[int] = mapped_column(Integer, default=0)  # 32-bit ARGB as in the Flutter client

    __table_args__ = (Index("ux_ab_tags_book_name", "book_id", "name", unique=True),)


class AbRule(Base):
    """Assignment of a shared address book to a user or a group. rule: 1 read, 2 write, 3 full."""
    __tablename__ = "ab_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    book_id: Mapped[int] = mapped_column(ForeignKey("ab_books.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"))
    rule: Mapped[int] = mapped_column(Integer, default=1)

    user: Mapped[User | None] = relationship()
    group: Mapped[Group | None] = relationship()


class ClientRelease(Base):
    """A set of client installers: the official RustDesk build or a custom (rebuilt) one."""
    __tablename__ = "client_releases"
    __table_args__ = (UniqueConstraint("kind", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))           # official | custom
    version: Mapped[str] = mapped_column(String(32))        # "1.5.5" or "1.5.5+003"
    release_id: Mapped[str] = mapped_column(String(40))     # "1.5.5" (official) or "v1.5.5+003" (custom)
    published: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    published_at: Mapped[datetime | None] = mapped_column(DateTime)
    note: Mapped[str] = mapped_column(String(255), default="")

    files: Mapped[list[ClientFile]] = relationship(back_populates="release", cascade="all, delete-orphan",
                                                   order_by="ClientFile.id")


class ClientFile(Base):
    __tablename__ = "client_files"
    __table_args__ = (UniqueConstraint("release_id", "platform", "arch", "format"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    release_id: Mapped[int] = mapped_column(ForeignKey("client_releases.id", ondelete="CASCADE"))
    platform: Mapped[str] = mapped_column(String(16))
    arch: Mapped[str] = mapped_column(String(16))
    format: Mapped[str] = mapped_column(String(16))
    file_name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    uploaded_by: Mapped[str] = mapped_column(String(64), default="")

    release: Mapped[ClientRelease] = relationship(back_populates="files")


class DownloadGrant(Base):
    """Short-lived permission to download clients, granted after the one-time code shown in the panel. Only a hash is stored."""
    __tablename__ = "download_grants"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UserGroup(Base):
    """Membership: a user can belong to several groups."""
    __tablename__ = "user_groups"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True, index=True)


class GroupInclude(Base):
    """Group `group_id` includes group `included_group_id`: the members of the included group
    get the devices of the including group."""
    __tablename__ = "group_includes"
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True)
    included_group_id: Mapped[int] = mapped_column(
        ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True, index=True)


class NotifyRule(Base):
    """What an event sends: the general rules (group_id NULL) or the custom rules of a group.
    `forced` applies to email only: members can't switch it off in their profile."""
    __tablename__ = "notify_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"))
    event: Mapped[str] = mapped_column(String(64))
    email: Mapped[bool] = mapped_column(Boolean, default=False)
    telegram: Mapped[bool] = mapped_column(Boolean, default=False)
    forced: Mapped[bool] = mapped_column(Boolean, default=False)

    __table_args__ = (
        UniqueConstraint("group_id", "event"),
        # NULLs are all different for UNIQUE: one general rule per event needs its own index
        Index("ux_notify_rules_general", "event", unique=True, sqlite_where=text("group_id IS NULL")),
    )


class UserNotifyOptout(Base):
    """An event the user switched off in the profile, for one source: the group sending the rule
    (via_group_id, NULL = the general rules of administrators) and the device's group
    (target_group_id, NULL for server and user events and for personal or unassigned devices)."""
    __tablename__ = "user_notify_optout"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    via_group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"))
    target_group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"))
    event: Mapped[str] = mapped_column(String(64))


class NotifyOutbox(Base):
    """A notification waiting to go out: one row per email recipient or Telegram chat. Deleting a group
    clears the group links, the row is still sent."""
    __tablename__ = "notify_outbox"
    id: Mapped[int] = mapped_column(primary_key=True)
    event: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    payload: Mapped[str] = mapped_column(Text, default="{}")   # JSON: the event data plus "at" (ISO UTC)
    channel: Mapped[str] = mapped_column(String(16))           # telegram | email
    target: Mapped[str] = mapped_column(String(64))            # the user id (email) or the chat id (Telegram)
    via_group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="SET NULL"))
    target_group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="SET NULL"))
    priority: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="pending")   # pending | sent | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_try_at: Mapped[datetime | None] = mapped_column(DateTime)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime)

    __table_args__ = (Index("ix_notify_outbox_channel_status", "channel", "status"),)
