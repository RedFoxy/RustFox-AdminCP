"""What a user can see: admins see everything; everyone else sees their own devices, those assigned
to their group and those of the other group members (like the client's "Group" tab)."""
from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .models import Device, User


def _visible(stmt, me: User):
    if me.is_admin:
        return stmt
    conds = [Device.user_id == me.id]
    if me.group_id:
        member_ids = select(User.id).where(User.group_id == me.group_id)
        conds += [Device.group_id == me.group_id, Device.user_id.in_(member_ids)]
    return stmt.where(or_(*conds))


def visible_devices_stmt(me: User):
    """The devices the user can see, unordered (each caller picks its own order)."""
    return _visible(select(Device), me)


def visible_ids_stmt(me: User):
    """The RustDesk IDs of those devices, to use as a subquery (no rows loaded)."""
    return _visible(select(Device.rd_id), me)


def can_see_rd_id(db: Session, me: User, rd_id: str) -> bool:
    dev = db.scalar(select(Device).where(Device.rd_id == rd_id))
    return bool(dev and can_see_device(me, dev))


def can_see_device(me: User, dev: Device) -> bool:
    if me.is_admin or dev.user_id == me.id:
        return True
    if not me.group_id:
        return False
    return dev.group_id == me.group_id or bool(dev.user and dev.user.group_id == me.group_id)
