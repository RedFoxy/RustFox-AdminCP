"""Protection page (limits of the built-in protection) and Blocked addresses page (bans, whitelist,
blacklist). Administrators only."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import events, ipguard, validate as v
from . import settings_store as st
from .config import get_settings
from .db import get_db, utcnow
from .i18n import Text
from .models import IpBan, IpListEntry
from .web import audit, check_csrf, client_ip, current_user, redirect, render, require_admin

router = APIRouter(prefix="/admin", dependencies=[Depends(check_csrf), Depends(require_admin)])

BAN_FIELDS = [f for f in st.FIELDS if f.group == st.G_BANS]
COUNT_FIELDS = [f for f in st.FIELDS if f.group == st.G_COUNTS]
RECENT = 50   # closed or expired bans shown
JAILS = {"short": "rustfox-admincp", "long": "rustfox-admincp-long"}


def _id(raw: str) -> int:
    """An id from a form: ASCII digits only."""
    n = v.plain_id(raw)
    if n is None:
        raise v.Invalid(Text("That entry isn't in the list any more: reload the page and try again."))
    return n


# ---------------------------------------------------------------- Protection

def _protection_page(request: Request, error=None, typed: dict | None = None, status: int = 200):
    s = get_settings()
    typed = typed or {}
    return render(request, "protection.html", {
        "bans": [{"f": f, "value": typed.get(f.name, getattr(s, f.name))} for f in BAN_FIELDS],
        "counts": [{"f": f, "on": typed.get(f.name, getattr(s, f.name)) == "1"} for f in COUNT_FIELDS],
        "error": error,
    }, status)


@router.get("/protection")
def protection_page(request: Request):
    return _protection_page(request)


@router.post("/protection")
async def protection_save(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    values = {f.name: str(form.get(f.name, ""))[:20] for f in BAN_FIELDS}   # each one checked by st.validate
    values |= {f.name: "1" if form.get(f.name) == "1" else "0" for f in COUNT_FIELDS}   # unticked: not sent
    try:
        changed = st.save(db, values, set())
    except ValueError as e:
        db.rollback()
        return _protection_page(request, e, values, 400)
    if changed:
        me = current_user(request)
        audit(db, request, me, "settings_edit", ", ".join(changed))
        events.emit("settings.changed", db, fields=list(changed), by=me.username)   # names only, never values
    db.commit()
    st.load(db)
    return redirect("/admin/protection?m=saved")


# ---------------------------------------------------------------- Blocked addresses

def _blocked_page(request: Request, db: Session, error=None, status: int = 200):
    now = utcnow()
    active = ipguard.active_bans(db)
    recent = db.scalars(select(IpBan).where(or_(IpBan.closed_at.is_not(None), IpBan.until <= now))
                        .order_by(IpBan.created_at.desc()).limit(RECENT)).all()
    entries = db.scalars(select(IpListEntry).order_by(IpListEntry.network)).all()
    return render(request, "blocked_ips.html", {
        "active": [{"b": b, "refused": ipguard.refused(b.id), "jail": JAILS.get(b.level)} for b in active],
        "recent": recent,
        "allow": [e for e in entries if e.kind == "allow"],
        "deny": [{"e": e, "refused": ipguard.refused(e.network)} for e in entries if e.kind == "deny"],
        "fail2ban": get_settings().security_log == "1",
        "my_ip": client_ip(request),
        "reason_labels": ipguard.REASON_LABELS,
        "error": error,
    }, status)


@router.get("/blocked-ips")
def blocked_ips_page(request: Request, db: Session = Depends(get_db)):
    return _blocked_page(request, db)


@router.post("/blocked-ips/unban")
def blocked_ip_unban(request: Request, ban_id: v.Line[20] = "", db: Session = Depends(get_db)):
    ban = ipguard.unban(db, _id(ban_id))
    if ban is None:
        raise HTTPException(400, "That ban isn't active.")
    audit(db, request, current_user(request), "ip_unblock", ban.network)
    db.commit()
    return redirect("/admin/blocked-ips?m=ip_unblocked")


@router.post("/blocked-ips/ban")
def blocked_ip_ban(request: Request, network: v.Line[100] = "", minutes: v.Line[10] = "",
                   db: Session = Depends(get_db)):
    mins = v.plain_int(minutes, 0, 10**9) or 0   # out of range: ipguard.ban says which range
    result = ipguard.ban(db, network, mins, current_user(request), admin_ip=client_ip(request))
    if not isinstance(result, IpBan):
        db.rollback()
        return _blocked_page(request, db, result, 400)
    audit(db, request, current_user(request), "ip_ban", f"{result.network}, {mins} min")
    db.commit()
    return redirect("/admin/blocked-ips?m=ip_banned")


def _add(request: Request, db: Session, kind: str, network: str, note: str, ban_id: str = ""):
    me = current_user(request)
    lift = _id(ban_id) if kind == "allow" and ban_id else None
    problem = ipguard.add_entry(db, kind, network, note, me, admin_ip=client_ip(request))
    if problem:
        return _blocked_page(request, db, problem, 400)
    added = ipguard.show(ipguard.parse_network(network))
    audit(db, request, me, f"ip_{kind}_add", added)
    if lift is not None:   # whitelisting a banned address lifts its ban too
        ban = ipguard.unban(db, lift)
        if ban is not None:
            audit(db, request, me, "ip_unblock", ban.network)
    db.commit()
    return redirect("/admin/blocked-ips?m=ip_listed")


@router.post("/blocked-ips/allow")
def blocked_ip_allow(request: Request, network: v.Line[100] = "", note: v.Line[255] = "", ban_id: v.Line[20] = "",
                     db: Session = Depends(get_db)):
    return _add(request, db, "allow", network, note, ban_id)


@router.post("/blocked-ips/deny")
def blocked_ip_deny(request: Request, network: v.Line[100] = "", note: v.Line[255] = "",
                    db: Session = Depends(get_db)):
    return _add(request, db, "deny", network, note)


@router.post("/blocked-ips/entry/delete")
def blocked_ip_entry_delete(request: Request, entry_id: v.Line[20] = "", db: Session = Depends(get_db)):
    e = ipguard.remove_entry(db, _id(entry_id))
    if e is None:
        raise HTTPException(400, "That entry doesn't exist.")
    audit(db, request, current_user(request), f"ip_{e.kind}_remove", e.network)
    db.commit()
    return redirect("/admin/blocked-ips?m=ip_unlisted")
