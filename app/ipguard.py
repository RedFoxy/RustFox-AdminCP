"""Built-in protection: failed attempts counted in memory per address, bans (with recidive), whitelist and
blacklist, and the middleware that refuses banned or blacklisted addresses before anything else runs.

Everything the middleware needs lives in memory (one uvicorn worker), guarded by a lock because the sync
endpoints run in a thread pool. The bans and the two lists are also stored in the database and loaded again
at startup and after every change made in the panel."""
from __future__ import annotations

import contextvars
import ipaddress
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import NamedTuple

from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from . import events, i18n, security_log, validate
from .config import get_settings
from .db import utcnow
from .i18n import N_, Text
from .models import IpBan, IpListEntry, User
from .security import ip_key

REASONS = ("admin", "client", "account", "download", "bad_request", "unknown_token")
REASON_LABELS = {   # how pages and notifications name them (translated when shown)
    "admin": N_("panel sign-in"), "client": N_("RustDesk client sign-in"),
    "account": N_("password reset or email confirmation"), "download": N_("download code"),
    "bad_request": N_("malformed requests"), "unknown_token": N_("unknown client tokens"),
}
MAX_KEYS = 20_000            # addresses remembered at most by each counter; beyond, the idle longest goes
NOTICES_PER_MINUTE = 200     # security notices beyond this are skipped (never the bans)
REFUSED_KEYS = 10_000   # refused-request counters kept at most
MIN_PREFIX = {4: 8, 6: 32}   # the widest network a list entry or a manual ban may name
SWEEP_AT = 1_000             # automatic bans in memory before the expired ones are swept on a new ban
ENTRY_KINDS = ("allow", "deny")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Block(NamedTuple):
    until: datetime | None   # None = blacklisted, until the entry is removed
    reason: str              # "ban" | "deny"


@dataclass
class _Counter:
    start: datetime
    n: int = 0
    reasons: list[str] = field(default_factory=list)


@dataclass
class _Ban:
    id: int
    until: datetime
    network: Network | None   # None for a key that isn't an address (only matched by key)


_lock = threading.Lock()
_counts: OrderedDict[str, _Counter] = OrderedDict()
_first: OrderedDict[tuple[str, str], datetime] = OrderedDict()
_bans: dict[str, _Ban] = {}          # automatic bans, by ip_key
_net_bans: list[_Ban] = []           # manual bans, matched by network
_allow: list[Network] = []
_deny: list[Network] = []
_refused: dict[int | str, int] = {}  # requests refused since a ban (by ban id) or by a blacklist entry
_notices = {"minute": None, "n": 0}
# True while handling a request whose direct peer is private and sent no X-Real-IP: that is usually the
# reverse proxy itself, shared by every request, so nothing in that request is counted (decided per request)
_exempt: contextvars.ContextVar[bool] = contextvars.ContextVar("ipguard_exempt", default=False)


def reset() -> None:
    """Forgets everything in memory (tests; reload() fills it again from the database)."""
    with _lock:
        _counts.clear()
        _first.clear()
        _bans.clear()
        _net_bans.clear()
        _allow.clear()
        _deny.clear()
        _refused.clear()
        _notices.update(minute=None, n=0)


# ---------------------------------------------------------------- addresses and networks

def _address(ip: str):
    """The address as ipaddress sees it (an IPv4-mapped IPv6 address becomes IPv4), or None."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def parse_network(text: str) -> Network | None:
    """An IP address or a network typed by an administrator, normalized (host bits cleared), or None."""
    return validate.ip_or_network(text)


def show(net: Network) -> str:
    """How a network is stored and shown: a single address without its /32 or /128."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def _key_network(key: str) -> Network | None:
    """The network an ip_key stands for (an IPv4 address or an IPv6 /64)."""
    return parse_network(key)


def too_wide(net: Network) -> Text | None:
    """Networks wider than /8 (IPv4) or /32 (IPv6) are refused: a whitelist that wide would switch the
    protection off, a blacklist or a ban that wide would lock almost everyone out."""
    least = MIN_PREFIX[net.version]
    if net.prefixlen < least:
        return Text("{network} is too wide: use at least /{n} (several entries if you need more).",
                    network=show(net), n=least)
    return None


_LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"),
             ipaddress.ip_network("::ffff:127.0.0.0/104"))


def loopback_problem(net: Network) -> Text | None:
    """Loopback is never banned automatically, and a ban or blacklist entry may not cover it either: the
    panel's own health check and local tools come from there."""
    if any(net.version == lo.version and net.overlaps(lo) for lo in _LOOPBACK):
        return Text("{network} includes loopback addresses (127.0.0.0/8 or ::1), which can't be blocked.",
                    network=show(net))
    return None


def direct_private(ip: str, via_header: bool) -> bool:
    """Whether a request comes straight from a private peer that sent no X-Real-IP."""
    if via_header:
        return False
    addr = _address(ip)
    return addr is not None and addr.is_private


def _never_counted(ip: str) -> bool:
    """Never counted or banned: addresses that don't parse (a unix socket gives ""), loopback, the whitelist,
    and anything during a request that came from a private peer without X-Real-IP (the proxy itself)."""
    addr = _address(ip)
    if addr is None or _exempt.get():
        return True
    return addr.is_loopback or any(addr in n for n in _allow)


# ---------------------------------------------------------------- failures and bans

def _enabled(reason: str) -> bool:
    return getattr(get_settings(), f"ip_count_{reason}", "0") == "1"


def _remember(store: OrderedDict, key, value) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > MAX_KEYS:
        store.popitem(last=False)   # the one idle for longest


def fail(db: Session, ip: str, reason: str) -> None:
    """One failed attempt from this address. At the limit the address is banned: the ban joins the caller's
    transaction (the caller commits) and security.ip_blocked goes out once."""
    if reason not in REASONS or not _enabled(reason):
        return
    s = get_settings()
    key = ip_key(ip)
    now = utcnow()
    with _lock:
        if _never_counted(ip) or _banned_key(key, now):
            return
        c = _counts.get(key)
        if c is None or now - c.start >= timedelta(minutes=s.ip_window_minutes):
            c = _Counter(start=now)
        c.n += 1
        if reason not in c.reasons:
            c.reasons.append(reason)
        if c.n < s.ip_max_fail:
            _remember(_counts, key, c)
            return
        _counts.pop(key, None)
    _create_ban(db, ip, key, c, now)


def _after_commit(db: Session, key: str, ban_id: int, write_line) -> None:
    """The fail2ban line goes out only once the ban is saved (the real address, so fail2ban bans it too).
    If the caller's transaction is rolled back instead, the ban is forgotten in memory as well."""
    state = {"done": False}

    def committed(session):
        # a savepoint released (events.emit uses one) fires after_commit too: only the real commit counts
        if not state["done"] and not session.in_nested_transaction():
            state["done"] = True
            write_line()

    def rolled_back(_session, transaction):
        if not state["done"] and transaction.parent is None:
            state["done"] = True
            with _lock:
                if key in _bans and _bans[key].id == ban_id:
                    del _bans[key]

    event.listen(db, "after_commit", committed)
    event.listen(db, "after_soft_rollback", rolled_back)


def _create_ban(db: Session, ip: str, key: str, c: _Counter, now: datetime) -> None:
    s = get_settings()
    earlier = db.scalar(select(func.count()).select_from(IpBan).where(
        IpBan.ip_key == key, IpBan.level != "manual",
        IpBan.created_at >= now - timedelta(hours=s.ip_recidive_hours))) or 0
    long = s.ip_recidive_bans > 0 and earlier + 1 >= s.ip_recidive_bans
    length = timedelta(days=s.ip_long_ban_days) if long else timedelta(minutes=s.ip_ban_minutes)
    net = _key_network(key)
    ban = IpBan(ip_key=key, network=show(net) if net else key, level="long" if long else "short",
                reasons=",".join(c.reasons), attempts=c.n, created_at=now, until=now + length)
    db.add(ban)
    db.flush()
    with _lock:
        _bans[key] = _Ban(ban.id, ban.until, net)
        if len(_bans) > SWEEP_AT:
            _sweep_locked(now)
    minutes = int(length.total_seconds() // 60)
    _after_commit(db, key, ban.id, lambda: security_log.ban(ip, ban.level, minutes, list(c.reasons)))
    events.emit("security.ip_blocked", db, ip=ip, minutes=minutes, long=long,
                attempts=c.n, reasons=list(c.reasons))


def first_in_window(ip: str, kind: str = "") -> bool:
    """True for the first call with this address (and kind) in the counting window: the notices for
    repeated failures go out once per window, not at every attempt."""
    key = (ip_key(ip), kind)
    now = utcnow()
    window = timedelta(minutes=get_settings().ip_window_minutes)
    with _lock:
        start = _first.get(key)
        if start is not None and now - start < window:
            _first.move_to_end(key)
            return False
        _remember(_first, key, now)
        return True


def notice_allowed() -> bool:
    """At most NOTICES_PER_MINUTE security notices a minute; the bans don't ask."""
    minute = utcnow().replace(second=0, microsecond=0)
    with _lock:
        if _notices["minute"] != minute:
            _notices.update(minute=minute, n=0)
        if _notices["n"] >= NOTICES_PER_MINUTE:
            return False
        _notices["n"] += 1
        return True


# ---------------------------------------------------------------- the check on every request

def _banned_key(key: str, now: datetime) -> _Ban | None:
    b = _bans.get(key)
    if b is not None and b.until <= now:
        del _bans[key]
        return None
    return b


def _sweep_locked(now: datetime) -> None:
    for k in [k for k, b in _bans.items() if b.until <= now]:
        del _bans[k]
    _net_bans[:] = [b for b in _net_bans if b.until > now]


def sweep() -> None:
    """Drops the bans that ended from memory (hourly, and when many automatic bans pile up)."""
    with _lock:
        _sweep_locked(utcnow())


def _count_refused(ref: int | str) -> None:
    if ref not in _refused and len(_refused) >= REFUSED_KEYS:
        _refused.pop(next(iter(_refused)))
    _refused[ref] = _refused.get(ref, 0) + 1


def check(ip: str) -> Block | None:
    """Whether a request from this address must be refused. Memory only, no database; a refusal is
    counted for the Blocked addresses page."""
    addr = _address(ip)
    now = utcnow()
    with _lock:
        if addr is not None and any(addr in n for n in _allow):
            return None
        if addr is not None:
            for n in _deny:
                if addr in n:
                    _count_refused(show(n))
                    return Block(None, "deny")
        b = _banned_key(ip_key(ip), now)
        if b is None and addr is not None:
            b = next((m for m in _net_bans if m.until > now and addr in m.network), None)
        if b is None:
            return None
        _count_refused(b.id)
        return Block(b.until, "ban")


def refused(ref: int | str) -> int:
    """Requests refused since the ban with this id (or by this blacklisted network)."""
    with _lock:
        return _refused.get(ref, 0)


# ---------------------------------------------------------------- loading and the panel's actions

def active_bans(db: Session) -> list[IpBan]:
    return list(db.scalars(select(IpBan).where(IpBan.closed_at.is_(None), IpBan.until > utcnow())
                           .order_by(IpBan.created_at.desc())))


def reload(db: Session) -> None:
    """Loads the active bans and both lists from the database into memory."""
    bans, nets = {}, []
    for b in active_bans(db):
        net = parse_network(b.network)
        if b.level == "manual" and net is not None:
            nets.append(_Ban(b.id, b.until, net))
        else:
            bans[b.ip_key] = _Ban(b.id, b.until, net)
    allow, deny = [], []
    for e in db.scalars(select(IpListEntry)):
        net = parse_network(e.network)
        if net is not None:
            (allow if e.kind == "allow" else deny).append(net)
    with _lock:
        _bans.clear()
        _bans.update(bans)
        _net_bans[:] = nets
        _allow[:] = allow
        _deny[:] = deny


def contains(net: Network, ip: str) -> bool:
    addr = _address(ip)
    return addr is not None and addr in net


def own_address_problem(net: Network, admin_ip: str) -> Text | None:
    if contains(net, admin_ip):
        return Text("{network} contains your own address ({ip}): you would lock yourself out.",
                    network=show(net), ip=admin_ip)
    return None


def unban(db: Session, ban_id: int) -> IpBan | None:
    """Lifts an active ban: it ends now, its row stays in the history, and the address counts from zero."""
    ban = db.get(IpBan, ban_id)
    now = utcnow()
    if ban is None or ban.closed_at is not None or ban.until <= now:
        return None
    ban.closed_at = now
    db.flush()
    with _lock:
        _counts.pop(ban.ip_key, None)
        for k in [k for k in _first if k[0] == ban.ip_key]:
            del _first[k]
    reload(db)
    return ban


def ban(db: Session, network: str | Network, minutes: int, user: User | None, admin_ip: str = ""):
    """A ban set by hand. Returns the IpBan, or a Text saying why it wasn't saved."""
    net = network if isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else parse_network(network)
    if net is None:
        return Text("Enter an IP address or a network, like 203.0.113.7 or 192.168.0.0/16.")
    if not 1 <= minutes <= 10080:   # at most a week, like the automatic ban length
        return Text("The ban lasts between {lo} and {hi} minutes.", lo=1, hi=10080)
    problem = too_wide(net) or loopback_problem(net) or own_address_problem(net, admin_ip)
    if problem:
        return problem
    for e in db.scalars(select(IpListEntry).where(IpListEntry.kind == "allow")):
        other = parse_network(e.network)
        if other is not None and other.version == net.version and net.overlaps(other):
            return Text("{network} overlaps {other}, which is in the whitelist.", network=show(net), other=e.network)
    now = utcnow()
    row = IpBan(ip_key=show(net), network=show(net), level="manual", reasons="", attempts=0, created_at=now,
                until=now + timedelta(minutes=minutes), created_by=user.id if user else None)
    db.add(row)
    db.flush()
    reload(db)
    return row


def add_entry(db: Session, kind: str, network: str, note: str, user: User | None, admin_ip: str = ""):
    """Adds a whitelist ("allow") or blacklist ("deny") entry. Returns None, or a Text saying why it
    wasn't saved."""
    if kind not in ENTRY_KINDS:
        return Text("That list doesn't exist.")
    net = parse_network(network)
    if net is None:
        return Text("Enter an IP address or a network, like 203.0.113.7 or 192.168.0.0/16.")
    note = " ".join((note or "").split())[:255]
    problem = too_wide(net) or ((loopback_problem(net) or own_address_problem(net, admin_ip))
                                if kind == "deny" else None)
    if problem:
        return problem
    for e in db.scalars(select(IpListEntry)):
        other = parse_network(e.network)
        if other is None or other.version != net.version or not net.overlaps(other):
            continue
        if e.kind == kind and other == net:
            return Text("{network} is already in this list.", network=show(net))
        if e.kind != kind:
            return (Text("{network} overlaps {other}, which is in the blacklist.", network=show(net), other=e.network)
                    if e.kind == "deny" else
                    Text("{network} overlaps {other}, which is in the whitelist.", network=show(net), other=e.network))
    db.add(IpListEntry(kind=kind, network=show(net), note=note, created_by=user.id if user else None))
    db.flush()
    reload(db)
    return None


def remove_entry(db: Session, entry_id: int) -> IpListEntry | None:
    e = db.get(IpListEntry, entry_id)
    if e is None:
        return None
    db.delete(e)
    db.flush()
    reload(db)
    return e


# ---------------------------------------------------------------- the middleware

def _refusal(path: str, block: Block):
    from starlette.responses import HTMLResponse, JSONResponse
    from .web import templates
    lang = i18n.default_language()
    _ = i18n.translator(lang)
    until = block.until.strftime("%Y-%m-%d %H:%M") + " UTC" if block.until else ""
    message = _("Your address is blocked until {until}.", until=until) if until else _("Your address is blocked.")
    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
               "Referrer-Policy": "same-origin"}
    if path.startswith("/api/"):
        return JSONResponse({"error": message}, status_code=403, headers=headers)
    page = templates.get_template("ip_blocked.html").render(_=_, lang=lang, message=message)
    return HTMLResponse(page, status_code=403, headers={
        **headers, "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; "
                                              "form-action 'none'; frame-ancestors 'none'"})


HEALTH = "/healthz"   # the container's health check


class Middleware:
    """Refuses requests from banned or blacklisted addresses before routing (pure ASGI, memory only)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] != HEALTH and not scope["path"].startswith("/static/"):
            from starlette.requests import Request
            from .web import client_address
            ip, via_header = client_address(Request(scope))
            block = check(ip)
            if block is not None:
                await _refusal(scope["path"], block)(scope, receive, send)
                return
            token = _exempt.set(direct_private(ip, via_header))   # seen by sync endpoints too (context copied)
            try:
                await self.app(scope, receive, send)
            finally:
                _exempt.reset(token)
            return
        await self.app(scope, receive, send)
