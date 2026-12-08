"""What a user can see: admins see everything; everyone else sees their own devices, those assigned
to their group and those of the other group members (like the client's "Group" tab)."""
from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .models import Device, User


def visible_devices_stmt(me: User):
    stmt = select(Device).order_by(Device.rd_id)
    if not me.is_admin:
        conds = [Device.user_id == me.id]
        if me.group_id:
            member_ids = select(User.id).where(User.group_id == me.group_id)
            conds += [Device.group_id == me.group_id, Device.user_id.in_(member_ids)]
        stmt = stmt.where(or_(*conds))
    return stmt


def visible_rd_ids(db: Session, me: User) -> set[str]:
    return {d.rd_id for d in db.scalars(visible_devices_stmt(me))}


def can_see_device(me: User, dev: Device) -> bool:
    if me.is_admin or dev.user_id == me.id:
        return True
    if not me.group_id:
        return False
    return dev.group_id == me.group_id or bool(dev.user and dev.user.group_id == me.group_id)
