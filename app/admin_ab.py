"""Panel: shared address books (creation, contacts, tags, assignments) and personal address books."""
from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from . import addressbook as ab, validate as v
from .db import get_db
from . import groups as grp
from .i18n import Text
from .models import AbBook, AbPeer, AbRule, AbTag, Device, Group, User
from .visibility import can_see_device, visible_devices_stmt
from .web import audit, check_csrf, current_user as _me, redirect, render, require_admin

router = APIRouter(prefix="/admin/ab", dependencies=[Depends(check_csrf)])
ADMIN = [Depends(require_admin)]


def _rule(db: Session, me: User, b: AbBook) -> int:
    """Admin: full control over all of them; user: their personal one and the ones shared with them (see addressbook)."""
    return ab.FULL if me.is_admin else ab.user_rule(db, me, b)


def _book(db: Session, bid: int, request: Request, need: int = ab.READ) -> AbBook:
    b = db.get(AbBook, bid)
    rule = _rule(db, _me(request), b) if b else 0
    if not rule:
        raise HTTPException(404, "Address book not found")
    if rule < need:
        raise HTTPException(403, "You don't have permission for this address book")
    return b


def _shared(db: Session, bid: int, request: Request) -> AbBook:
    b = _book(db, bid, request, ab.FULL)
    if b.personal:
        raise HTTPException(400, "This only works on shared address books")
    return b


def _owner_name(b: AbBook) -> str:
    return b.owner.username if b.owner else "?"


def _title(b: AbBook) -> str:
    """Name shown on the page: the owner for a personal address book."""
    return _owner_name(b) if b.personal else b.name


def _label(b: AbBook) -> str:
    """Name written in the audit log."""
    return f"personal: {_owner_name(b)}" if b.personal else b.name


def _rule_target(r: AbRule) -> str:
    """Who an assignment is for, in the audit log."""
    return f"user {r.user.username}" if r.user else f"group {r.group.name}" if r.group else "?"


def _back(b: AbBook, m: str, anchor: str = "") -> object:
    return redirect(f"/admin/ab/{b.id}?m={m}{anchor}")


PLATFORMS = ("", "Windows", "Mac OS", "Linux", "Android")   # what the RustDesk client shows


def _check_color(color: str) -> None:
    if v.color(color) is None:
        raise v.Invalid(Text("Pick the tag color with the color picker."))


def _platform(os_name: str) -> str:
    o = (os_name or "").lower()
    for key, name in (("windows", "Windows"), ("mac", "Mac OS"), ("linux", "Linux"), ("android", "Android")):
        if o.startswith(key):
            return name
    return ""


async def _form_list(request: Request, key: str) -> list[str]:
    return [str(x) for x in (await request.form()).getlist(key)]


def _book_page(request: Request, db: Session, b: AbBook, error: str = "", status: int = 200):
    peers = db.scalars(select(AbPeer).where(AbPeer.book_id == b.id).order_by(AbPeer.alias, AbPeer.rd_id)).all()
    tags = db.scalars(select(AbTag).where(AbTag.book_id == b.id).order_by(AbTag.name)).all()
    rules = db.scalars(select(AbRule).where(AbRule.book_id == b.id)).all()
    in_book = {p.rd_id for p in peers}
    me = _me(request)
    devices = [d for d in db.scalars(visible_devices_stmt(me).order_by(Device.rd_id)) if d.rd_id not in in_book]
    rule = _rule(db, me, b)
    return render(request, "ab_book.html", {
        "rule": rule, "can_write": rule >= ab.WRITE, "can_manage": rule >= ab.FULL,
        "b": b, "label": _title(b), "peers": peers, "tags": tags, "rules": rules, "devices": devices,
        "users": db.scalars(select(User).order_by(User.username)).all() if me.is_admin else [],
        "groups": db.scalars(select(Group).order_by(Group.name)).all() if me.is_admin else [],
        "rule_names": ab.RULES, "peer_tags": ab.peer_tags, "hexcolor": ab.color_to_hex,
        "tag_ids": {t.name: t.id for t in tags},
        "tag_count": Counter(t for p in peers for t in set(ab.peer_tags(p))), "error": error,
    }, status)


# ---------------------------------------------------------------- list / creation

def _ab_sections(db: Session, me: User, only: str):
    """Address books of a non-administrator in sections: personal, one per effective group, shared directly."""
    books = ab.shared_books_for(db, me)
    level = {b.id: r for b, r in books}
    by_id = {b.id: b for b, _r in books}
    group_ids = grp.effective_group_ids(db, me)
    by_group: dict[int, list] = {}
    direct = []
    if by_id:
        for r in db.scalars(select(AbRule).where(AbRule.book_id.in_(list(by_id)), or_(
                AbRule.user_id == me.id, AbRule.group_id.in_(group_ids or [0]))).order_by(AbRule.id)):
            row = (by_id[r.book_id], level[r.book_id])
            target = direct if r.user_id == me.id else by_group.setdefault(r.group_id, [])
            if row not in target:
                target.append(row)
    sections = [{"key": "personal", "kind": "personal", "title": Text("Personal"), "rows": []}]
    for g in db.scalars(select(Group).where(Group.id.in_(group_ids or [0])).order_by(Group.name)):
        sections.append({"key": f"g{g.id}", "kind": "group", "title": g.name,
                         "rows": sorted(by_group.get(g.id, []), key=lambda x: x[0].name.lower())})
    sections.append({"key": "direct", "kind": "direct", "title": Text("Shared with me"),
                     "rows": sorted(direct, key=lambda x: x[0].name.lower())})
    if only:
        return [x for x in sections if x["key"] == only], sections
    return [x for x in sections if x["kind"] == "personal" or x["rows"]], sections


@router.get("")
def ab_list(request: Request, s: str = "", db: Session = Depends(get_db)):
    me = _me(request)
    counts = dict(db.execute(select(AbPeer.book_id, func.count()).group_by(AbPeer.book_id)).all())
    if not me.is_admin:
        mine = ab.personal_book(db, me)
        shown, everything = _ab_sections(db, me, s)
        return render(request, "ab_list.html", {"mine": mine, "sections": shown, "choices": everything, "s": s,
                                                "counts": counts, "rule_names": ab.RULES})
    shared = db.scalars(select(AbBook).where(AbBook.personal.is_(False)).order_by(AbBook.name)).all()
    rules: dict[int, list] = {}
    for r in db.scalars(select(AbRule).options(selectinload(AbRule.user), selectinload(AbRule.group))):
        if r.user or r.group:
            rules.setdefault(r.book_id, []).append(r)
    # sections: the admin's own book, one per group with shared books, then the shared books of nobody's group
    by_group: dict[int, list] = {}
    in_group = set()
    for b in shared:
        for r in rules.get(b.id, []):
            if r.group:
                by_group.setdefault(r.group.id, []).append(b)
                in_group.add(b.id)
    names = dict(db.execute(select(Group.id, Group.name)).all())
    sections = [{"kind": "personal", "title": Text("Personal"), "rows": []}]
    sections += [{"kind": "group", "title": names[gid], "rows": bs}
                 for gid, bs in sorted(by_group.items(), key=lambda kv: names[kv[0]].lower())]
    sections.append({"kind": "other", "title": Text("Other shared address books"),
                     "rows": [b for b in shared if b.id not in in_group]})
    personal = {b.owner_id: b for b in db.scalars(select(AbBook).where(AbBook.personal.is_(True)))}
    users = db.scalars(select(User).order_by(User.username)).all()
    return render(request, "ab_list.html", {"sections": sections, "mine": ab.personal_book(db, me), "counts": counts,
                                            "rules": rules, "personal": personal, "users": users,
                                            "rule_names": ab.RULES})


@router.post("/new", dependencies=ADMIN)
def ab_create(request: Request, name: v.Line[64], note: v.Line[255] = "", db: Session = Depends(get_db)):
    name = name.strip()
    if not ab.valid_book_name(name) or db.scalar(select(AbBook).where(AbBook.personal.is_(False), AbBook.name == name)):
        return redirect("/admin/ab?m=ab_name")
    b = AbBook(guid=ab.new_guid(), name=name, note=note.strip(), personal=False, owner_id=_me(request).id)
    db.add(b)
    db.flush()
    audit(db, request, _me(request), "ab_create", name)
    db.commit()
    return redirect(f"/admin/ab/{b.id}?m=created")


@router.get("/user/{uid}")
def ab_personal(request: Request, uid: v.Id, db: Session = Depends(get_db)):
    u = db.get(User, uid)
    if not u or (u.id != _me(request).id and not _me(request).is_admin):
        raise HTTPException(404, "User not found")
    return redirect(f"/admin/ab/{ab.personal_book(db, u).id}")


# ---------------------------------------------------------------- address book

@router.get("/{bid}")
def ab_detail(request: Request, bid: v.Id, db: Session = Depends(get_db)):
    return _book_page(request, db, _book(db, bid, request))


@router.post("/{bid}")
def ab_save(request: Request, bid: v.Id, name: v.Line[64], note: v.Line[255] = "", db: Session = Depends(get_db)):
    b = _shared(db, bid, request)
    name = name.strip()
    clash = db.scalar(select(AbBook).where(AbBook.personal.is_(False), AbBook.name == name, AbBook.id != b.id))
    if not ab.valid_book_name(name) or clash:
        return _book_page(request, db, b, "That name isn't valid or another address book already uses it.", 400)
    b.name, b.note = name, note.strip()
    ab.touch(b)
    audit(db, request, _me(request), "ab_edit", name)
    db.commit()
    return _back(b, "saved")


@router.post("/{bid}/delete", dependencies=ADMIN)
def ab_delete(request: Request, bid: v.Id, db: Session = Depends(get_db)):
    b = _shared(db, bid, request)
    audit(db, request, _me(request), "ab_delete", b.name)
    db.delete(b)
    db.commit()
    return redirect("/admin/ab?m=deleted")


@router.get("/{bid}/tags.css")
def ab_tags_css(request: Request, bid: v.Id, db: Session = Depends(get_db)):
    # tag colors as a stylesheet (the CSP does not allow inline styles)
    css = "".join(f".tag-{t.id}{{--tag:{ab.color_to_hex(t.color)}}}\n"
                  for t in db.scalars(select(AbTag).where(AbTag.book_id == _book(db, bid, request).id)))
    return Response(css, media_type="text/css")


# ---------------------------------------------------------------- contacts

@router.post("/{bid}/peers/add")
async def peer_add(request: Request, bid: v.Id, rd_id: v.Line[128] = "", alias: v.Line[128] = "",
                   note: v.Block[1000] = "", password: str = Form("", max_length=128), force_relay: str = Form(""),
                   db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    rd_id = rd_id.strip().replace(" ", "")
    if ab.get_peer(db, b, rd_id):
        return _book_page(request, db, b, Text("{id} is already in this address book.", id=rd_id), 400)
    data = {"id": rd_id, "alias": alias, "note": note, "tags": await _form_list(request, "tags"),
            "forceAlwaysRelay": bool(force_relay)}
    if password and not b.personal:
        data["password"] = password
    dev = db.scalar(select(Device).where(Device.rd_id == rd_id))
    if dev and can_see_device(_me(request), dev):  # data taken from the registered device
        data.update({"hostname": dev.hostname, "username": dev.os_username, "platform": _platform(dev.os)})
        data["alias"] = alias or dev.alias or dev.hostname
    try:
        ab.add_peer(db, b, data)
    except ab.AbError as e:
        db.rollback()
        return _book_page(request, db, b, e, 400)
    audit(db, request, _me(request), "ab_peer_add", f"{_label(b)}: {rd_id}")
    db.commit()
    return _back(b, "created", "#contatti")


@router.post("/{bid}/peers/add-devices")
async def peer_add_devices(request: Request, bid: v.Id, db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    me = _me(request)
    ids = v.ids((await _form_list(request, "device"))[:ab.MAX_PEERS_PER_BOOK])
    if ids is None:
        return _book_page(request, db, b, Text("One of the selected devices doesn't exist."), 400)
    in_book = set(db.scalars(select(AbPeer.rd_id).where(AbPeer.book_id == b.id)))
    room = ab.MAX_PEERS_PER_BOOK - len(in_book)
    added = []
    for dev in db.scalars(select(Device).where(Device.id.in_(ids)).order_by(Device.rd_id)) if ids else []:
        if dev.rd_id in in_book or not ab.valid_peer_id(dev.rd_id) or not can_see_device(me, dev):
            continue
        if len(added) >= room:
            db.rollback()
            return _book_page(request, db, b, ab.AbError("This address book already has {n} contacts",
                                                          n=ab.MAX_PEERS_PER_BOOK), 400)
        p = AbPeer(book_id=b.id, rd_id=dev.rd_id)
        db.add(p)
        ab.apply_peer_fields(db, b, p, {"alias": dev.alias or dev.hostname, "hostname": dev.hostname,
                                        "username": dev.os_username, "platform": _platform(dev.os)})
        added.append(dev.rd_id)
    if added:
        ab.touch(b)
        audit(db, request, _me(request), "ab_peer_add", f"{_label(b)}: {', '.join(added)}")
    db.commit()
    return _back(b, "created", "#contatti")


@router.get("/{bid}/peers/{pid}")
def peer_edit(request: Request, bid: v.Id, pid: v.Id, db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    p = db.get(AbPeer, pid)
    if not p or p.book_id != b.id:
        raise HTTPException(404, "Contact not found")
    tags = db.scalars(select(AbTag).where(AbTag.book_id == b.id).order_by(AbTag.name)).all()
    return render(request, "ab_peer.html", {"b": b, "label": _title(b), "p": p, "tags": tags,
                                            "current": set(ab.peer_tags(p))})


@router.post("/{bid}/peers/{pid}")
async def peer_save(request: Request, bid: v.Id, pid: v.Id, alias: v.Line[128] = "", note: v.Block[1000] = "",
                    hostname: v.Line[255] = "", username: v.Line[255] = "", platform: v.Line[64] = "",
                    password: str = Form("", max_length=128), clear_password: str = Form(""),
                    force_relay: str = Form(""), rdp_port: v.Line[8] = "",
                    rdp_username: v.Line[128] = "", db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    p = db.get(AbPeer, pid)
    if not p or p.book_id != b.id:
        raise HTTPException(404, "Contact not found")
    # the list, or what a RustDesk client stored (shown as an extra option in the form)
    if v.one_of(platform, PLATFORMS) is None and platform != v.clean_line(p.platform, 64).strip():
        raise v.Invalid(Text("Pick an operating system from the list."))
    if rdp_port and v.plain_int(rdp_port, 1, 65535) is None:
        raise v.Invalid(Text("The RDP port is a number between 1 and 65535."))
    data = {"id": p.rd_id, "alias": alias, "note": note, "hostname": hostname, "username": username,
            "platform": platform, "tags": await _form_list(request, "tags"), "forceAlwaysRelay": bool(force_relay),
            "rdpPort": rdp_port, "rdpUsername": rdp_username}
    if clear_password:
        data["hash" if b.personal else "password"] = ""
    elif password and not b.personal:
        data["password"] = password
    ab.update_peer(db, b, data)
    audit(db, request, _me(request), "ab_peer_edit", f"{_label(b)}: {p.rd_id}")
    db.commit()
    return _back(b, "saved", "#contatti")


@router.post("/{bid}/peers/{pid}/delete")
def peer_delete(request: Request, bid: v.Id, pid: v.Id, db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    p = db.get(AbPeer, pid)
    if p and p.book_id == b.id:
        ab.delete_peers(db, b, [p.rd_id])
        audit(db, request, _me(request), "ab_peer_delete", f"{_label(b)}: {p.rd_id}")
        db.commit()
    return _back(b, "deleted", "#contatti")


# ---------------------------------------------------------------- tags

@router.post("/{bid}/tags/add")
def tag_add(request: Request, bid: v.Id, name: v.Line[64], color: v.Line[7] = "", db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    _check_color(color)
    try:
        ab.add_tag(db, b, name, ab.hex_to_color(color))
    except ab.AbError as e:
        db.rollback()
        return _book_page(request, db, b, e, 400)
    audit(db, request, _me(request), "ab_tag_add", f"{_label(b)}: {name.strip()}")
    db.commit()
    return _back(b, "created", "#etichette")


@router.post("/{bid}/tags/{tid}")
def tag_save(request: Request, bid: v.Id, tid: v.Id, name: v.Line[64], color: v.Line[7] = "",
             db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    _check_color(color)
    t = db.get(AbTag, tid)
    if not t or t.book_id != b.id:
        raise HTTPException(404, "Tag not found")
    old = t.name
    try:
        ab.rename_tag(db, b, old, name)
        ab.update_tag(db, b, name.strip() or old, ab.hex_to_color(color))
    except ab.AbError as e:
        db.rollback()
        return _book_page(request, db, b, e, 400)
    audit(db, request, _me(request), "ab_tag_edit", f"{_label(b)}: {old} -> {t.name}")
    db.commit()
    return _back(b, "saved", "#etichette")


@router.post("/{bid}/tags/{tid}/delete")
def tag_delete(request: Request, bid: v.Id, tid: v.Id, db: Session = Depends(get_db)):
    b = _book(db, bid, request, ab.WRITE)
    t = db.get(AbTag, tid)
    if t and t.book_id == b.id:
        name = t.name
        ab.delete_tags(db, b, [name])
        audit(db, request, _me(request), "ab_tag_delete", f"{_label(b)}: {name}")
        db.commit()
    return _back(b, "deleted", "#etichette")


# ---------------------------------------------------------------- assignments

def _rule_value(raw: str) -> int:
    """The access level picked in the form: 1, 2 or 3."""
    if v.one_of(raw, ("1", "2", "3")) is None:
        raise v.Invalid(Text("Pick an access level from the list."))
    return int(raw)


@router.post("/{bid}/rules/add", dependencies=ADMIN)
def rule_add(request: Request, bid: v.Id, target: v.Line[20], rule: v.Line[1] = "1", db: Session = Depends(get_db)):
    b = _shared(db, bid, request)
    level = _rule_value(rule)
    kind, _, raw = target.partition(":")
    model, col = {"u": (User, AbRule.user_id), "g": (Group, AbRule.group_id)}.get(kind, (None, None))
    pk = v.plain_id(raw)
    obj = db.get(model, pk) if model and pk is not None else None
    if not obj:
        return _book_page(request, db, b, "Pick a user or a group.", 400)
    r = db.scalar(select(AbRule).where(AbRule.book_id == b.id, col == obj.id))
    if not r:
        r = AbRule(book_id=b.id, user_id=obj.id if kind == "u" else None, group_id=obj.id if kind == "g" else None)
        db.add(r)
    r.rule = level
    who = f"user {obj.username}" if kind == "u" else f"group {obj.name}"
    audit(db, request, _me(request), "ab_share", f"{b.name}: {who} = {ab.RULES[r.rule]}")
    db.commit()
    return _back(b, "saved", "#assegnazioni")


@router.post("/{bid}/rules/{rid}", dependencies=ADMIN)
def rule_save(request: Request, bid: v.Id, rid: v.Id, rule: v.Line[1] = "1", db: Session = Depends(get_db)):
    b = _shared(db, bid, request)
    level = _rule_value(rule)
    r = db.get(AbRule, rid)
    if not r or r.book_id != b.id:
        raise HTTPException(404, "Assignment not found")
    r.rule = level
    audit(db, request, _me(request), "ab_share", f"{b.name}: {_rule_target(r)} = {ab.RULES[r.rule]}")
    db.commit()
    return _back(b, "saved", "#assegnazioni")


@router.post("/{bid}/rules/{rid}/delete", dependencies=ADMIN)
def rule_delete(request: Request, bid: v.Id, rid: v.Id, db: Session = Depends(get_db)):
    b = _shared(db, bid, request)
    r = db.get(AbRule, rid)
    if r and r.book_id == b.id:
        who = _rule_target(r)
        db.delete(r)
        audit(db, request, _me(request), "ab_unshare", f"{b.name}: {who}")
        db.commit()
    return _back(b, "deleted", "#assegnazioni")
