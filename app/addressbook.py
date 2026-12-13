"""RustDesk address books: logic shared by the client API and the web panel.

Every user has a personal address book; the admin creates shared address books and assigns them to users or
groups with a level (1 read, 2 read/write, 3 full control). Administrators
always have full control over every shared address book.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .db import utcnow
from .groups import effective_groups_stmt
from .i18n import UserError
from .models import AbBook, AbPeer, AbRule, AbTag, AddressBook, User
from . import validate

READ, WRITE, FULL = 1, 2, 3
RULES = {READ: "read only", WRITE: "read and write", FULL: "full control"}
MAX_PEERS_PER_BOOK = 1000
MAX_TAGS_PER_BOOK = 200
MAX_TAGS_PER_PEER = 50
RESERVED_NAMES = {"my address book", "la mia rubrica"}   # the client's local name for the personal address book
DEFAULT_COLOR = 0xFF0B6BCB


class AbError(UserError):
    """An address book error, with the HTTP status the client API answers with."""

    def __init__(self, msg: str, status: int = 400, **kw):
        super().__init__(msg, **kw)
        self.status = status


def _s(v: Any, n: int) -> str:
    """A text from a client or a form, trimmed, without control characters, cut to n characters."""
    return validate.clean_line(v, 10 * n).strip()[:n]


def valid_peer_id(v: Any) -> bool:
    """An address book contact: a RustDesk ID, an IP address, a host name or [IPv6]:port."""
    return validate.rustdesk_id(v, address=True) is not None


def valid_book_name(name: str) -> bool:
    return bool(name) and name.lower() not in RESERVED_NAMES


def color_ok(v: Any) -> int:
    try:
        c = int(v)
    except (TypeError, ValueError):
        return DEFAULT_COLOR
    return c if 0 <= c <= 0xFFFFFFFF else DEFAULT_COLOR


def color_to_hex(c: int) -> str:
    return f"#{c & 0xFFFFFF:06x}"


def hex_to_color(h: str) -> int:
    h = (h or "").lstrip("#")
    return 0xFF000000 | int(h, 16) if re.fullmatch(r"[0-9a-fA-F]{6}", h) else DEFAULT_COLOR


# ---------------------------------------------------------------- address books and permissions

def new_guid() -> str:
    return str(uuid.uuid4())


def personal_book(db: Session, user: User) -> AbBook:
    """The user's personal address book; on the first request it imports the old 'legacy' address book."""
    book = db.scalar(select(AbBook).where(AbBook.personal.is_(True), AbBook.owner_id == user.id))
    if book:
        return book
    book = AbBook(guid=new_guid(), name="", personal=True, owner_id=user.id)
    db.add(book)
    db.flush()
    legacy = db.get(AddressBook, user.id)
    if legacy and legacy.data:
        try:
            import_legacy(db, book, legacy.data)
        except (ValueError, AttributeError, TypeError):
            pass
    db.commit()
    return book


def delete_user_books(db: Session, user_id: int) -> None:
    for b in db.scalars(select(AbBook).where(AbBook.personal.is_(True), AbBook.owner_id == user_id)):
        db.delete(b)


def user_rule(db: Session, user: User, book: AbBook) -> int:
    """A user's access level to an address book (0 = none)."""
    if book.personal:
        return FULL if book.owner_id == user.id else 0
    if user.is_admin:
        return FULL
    conds = [AbRule.user_id == user.id, AbRule.group_id.in_(effective_groups_stmt(user.id))]
    return db.scalar(select(func.max(AbRule.rule)).where(AbRule.book_id == book.id, or_(*conds))) or 0


def shared_books_for(db: Session, user: User) -> list[tuple[AbBook, int]]:
    """The shared address books the user can see, with their access level (one query)."""
    shared = select(AbBook).where(AbBook.personal.is_(False)).order_by(AbBook.name)
    if user.is_admin:
        return [(b, FULL) for b in db.scalars(shared)]
    conds = [AbRule.user_id == user.id, AbRule.group_id.in_(effective_groups_stmt(user.id))]
    best = (select(AbRule.book_id, func.max(AbRule.rule).label("rule")).where(or_(*conds))
            .group_by(AbRule.book_id).subquery())
    return [(b, r) for b, r in db.execute(shared.add_columns(best.c.rule).join(best, best.c.book_id == AbBook.id))
            if r]


def book_for(db: Session, user: User, guid: str, need: int) -> AbBook:
    book = db.scalar(select(AbBook).where(AbBook.guid == (guid or "")[:36]))
    rule = user_rule(db, user, book) if book else 0
    if not rule:
        raise AbError("Address book not found", 404)
    if rule < need:
        raise AbError("You don't have permission for this address book", 403)
    return book


def touch(book: AbBook) -> None:
    book.updated_at = utcnow()


# ---------------------------------------------------------------- contacts

def peer_tags(p: AbPeer) -> list[str]:
    try:
        t = json.loads(p.tags or "[]")
        return [x for x in t if isinstance(x, str)] if isinstance(t, list) else []
    except ValueError:
        return []


def tag_names(db: Session, book: AbBook) -> set[str]:
    return set(db.scalars(select(AbTag.name).where(AbTag.book_id == book.id)))


def _clean_tags(raw: Any, allowed: set[str]) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for t in raw:
        if isinstance(t, str) and t in allowed and t not in out:
            out.append(t)
    return out[:MAX_TAGS_PER_PEER]


def peer_json(book: AbBook, p: AbPeer) -> dict:
    d: dict[str, Any] = {"id": p.rd_id, "alias": p.alias, "tags": peer_tags(p), "note": p.note,
                         "username": p.username, "hostname": p.hostname, "platform": p.platform}
    if book.personal:
        d["hash"] = p.hash
    else:
        d["password"] = p.password
    if p.force_relay:
        d["forceAlwaysRelay"] = "true"
    for k, v in (("rdpPort", p.rdp_port), ("rdpUsername", p.rdp_username), ("loginName", p.login_name)):
        if v:
            d[k] = v
    return d


# client JSON field -> (column, maximum length)
_FIELDS = {
    "alias": ("alias", 128), "note": ("note", 1000), "username": ("username", 255),
    "hostname": ("hostname", 255), "platform": ("platform", 64), "rdpPort": ("rdp_port", 8),
    "rdpUsername": ("rdp_username", 128), "loginName": ("login_name", 128),
    "hash": ("hash", 128), "password": ("password", 128),
}


def apply_peer_fields(db: Session, book: AbBook, p: AbPeer, data: dict, allowed: set[str] | None = None) -> None:
    """allowed: the book's tag names, when the caller already has them."""
    for key, (col, n) in _FIELDS.items():
        if key not in data:
            continue
        if key == "hash" and not book.personal or key == "password" and book.personal:
            continue
        if key in ("hash", "password"):   # secrets: kept as typed
            setattr(p, col, ("" if data[key] is None else str(data[key])).strip()[:n])
        elif key == "note":   # the only field on several lines
            setattr(p, col, validate.clean_block(data[key], 10 * n).strip()[:n])
        else:
            setattr(p, col, _s(data[key], n))
    if "tags" in data:
        allowed = tag_names(db, book) if allowed is None else allowed
        p.tags = json.dumps(_clean_tags(data["tags"], allowed), ensure_ascii=False)
    if "forceAlwaysRelay" in data:
        v = data["forceAlwaysRelay"]
        p.force_relay = v is True or str(v).lower() == "true"
    p.updated_at = utcnow()


def get_peer(db: Session, book: AbBook, rd_id: str) -> AbPeer | None:
    return db.scalar(select(AbPeer).where(AbPeer.book_id == book.id, AbPeer.rd_id == rd_id))


def peer_count(db: Session, book: AbBook) -> int:
    return db.scalar(select(func.count()).select_from(AbPeer).where(AbPeer.book_id == book.id)) or 0


def add_peer(db: Session, book: AbBook, data: dict) -> AbPeer:
    rd_id = data.get("id")
    if not valid_peer_id(rd_id):
        raise AbError("Invalid ID")
    p = get_peer(db, book, rd_id)
    if not p:
        if peer_count(db, book) >= MAX_PEERS_PER_BOOK:
            raise AbError("This address book already has {n} contacts", n=MAX_PEERS_PER_BOOK)
        p = AbPeer(book_id=book.id, rd_id=rd_id)
        db.add(p)
    apply_peer_fields(db, book, p, data)
    touch(book)
    return p


def update_peer(db: Session, book: AbBook, data: dict) -> AbPeer:
    p = get_peer(db, book, data.get("id") if isinstance(data.get("id"), str) else "")
    if not p:
        raise AbError("Contact not found", 404)
    apply_peer_fields(db, book, p, data)
    touch(book)
    return p


def delete_peers(db: Session, book: AbBook, ids: list) -> None:
    ids = [i for i in ids if isinstance(i, str)][:MAX_PEERS_PER_BOOK]
    if ids:
        db.query(AbPeer).filter(AbPeer.book_id == book.id, AbPeer.rd_id.in_(ids)).delete()
        touch(book)


# ---------------------------------------------------------------- tags

def add_tag(db: Session, book: AbBook, name: Any, color: Any) -> None:
    name = _s(name, 64)
    if not name:
        raise AbError("The tag name is empty")
    t = db.scalar(select(AbTag).where(AbTag.book_id == book.id, AbTag.name == name))
    if not t:
        if db.scalar(select(func.count()).select_from(AbTag).where(AbTag.book_id == book.id)) >= MAX_TAGS_PER_BOOK:
            raise AbError("This address book already has {n} tags", n=MAX_TAGS_PER_BOOK)
        t = AbTag(book_id=book.id, name=name)
        db.add(t)
    t.color = color_ok(color)
    touch(book)


def update_tag(db: Session, book: AbBook, name: Any, color: Any) -> None:
    t = db.scalar(select(AbTag).where(AbTag.book_id == book.id, AbTag.name == _s(name, 64)))
    if not t:
        raise AbError("Tag not found", 404)
    t.color = color_ok(color)
    touch(book)


def _retag(db: Session, book: AbBook, fn) -> None:
    for p in db.scalars(select(AbPeer).where(AbPeer.book_id == book.id)):
        old = peer_tags(p)
        new: list[str] = []
        for t in old:
            r = fn(t)
            if r and r not in new:
                new.append(r)
        if new != old:
            p.tags = json.dumps(new, ensure_ascii=False)


def rename_tag(db: Session, book: AbBook, old: Any, new: Any) -> None:
    old, new = _s(old, 64), _s(new, 64)
    t = db.scalar(select(AbTag).where(AbTag.book_id == book.id, AbTag.name == old))
    if not t:
        raise AbError("Tag not found", 404)
    if not new:
        raise AbError("The tag name is empty")
    if new == old:
        return
    if db.scalar(select(AbTag).where(AbTag.book_id == book.id, AbTag.name == new)):
        raise AbError("There is already a tag with this name")
    t.name = new
    _retag(db, book, lambda x: new if x == old else x)
    touch(book)


def delete_tags(db: Session, book: AbBook, names: list) -> None:
    names = {n for n in names if isinstance(n, str)}
    if not names:
        return
    db.query(AbTag).filter(AbTag.book_id == book.id, AbTag.name.in_(names)).delete()
    _retag(db, book, lambda x: None if x in names else x)
    touch(book)


def tags_json(db: Session, book: AbBook) -> list[dict]:
    return [{"name": t.name, "color": t.color}
            for t in db.scalars(select(AbTag).where(AbTag.book_id == book.id).order_by(AbTag.name))]


# ---------------------------------------------------------------- legacy format (a single JSON document)

def import_legacy(db: Session, book: AbBook, data: str) -> None:
    """Replaces the address book's contents with the 'legacy' document {tags, peers, tag_colors}."""
    doc = json.loads(data) if data else {}
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    colors = doc.get("tag_colors") or {}
    if isinstance(colors, str):
        colors = json.loads(colors or "{}")
    if not isinstance(colors, dict):
        colors = {}
    db.query(AbPeer).filter(AbPeer.book_id == book.id).delete()
    db.query(AbTag).filter(AbTag.book_id == book.id).delete()
    db.flush()
    names: list[str] = []
    for t in doc.get("tags") or []:
        t = _s(t, 64)
        if t and t not in names and len(names) < MAX_TAGS_PER_BOOK:
            names.append(t)
            db.add(AbTag(book_id=book.id, name=t, color=color_ok(colors.get(t))))
    db.flush()
    seen: set[str] = set()
    for raw in (doc.get("peers") or [])[:MAX_PEERS_PER_BOOK]:
        if not isinstance(raw, dict) or not valid_peer_id(raw.get("id")) or raw["id"] in seen:
            continue
        seen.add(raw["id"])
        p = AbPeer(book_id=book.id, rd_id=raw["id"])
        db.add(p)
        apply_peer_fields(db, book, p, raw, set(names))
    touch(book)


def export_legacy(db: Session, book: AbBook) -> str:
    tags = db.scalars(select(AbTag).where(AbTag.book_id == book.id).order_by(AbTag.name)).all()
    peers = []
    for p in db.scalars(select(AbPeer).where(AbPeer.book_id == book.id).order_by(AbPeer.rd_id)):
        peers.append({"id": p.rd_id, "username": p.username, "hostname": p.hostname, "platform": p.platform,
                      "alias": p.alias, "tags": peer_tags(p), "hash": p.hash})
    return json.dumps({"tags": [t.name for t in tags], "peers": peers,
                       "tag_colors": json.dumps({t.name: t.color for t in tags})}, ensure_ascii=False)
