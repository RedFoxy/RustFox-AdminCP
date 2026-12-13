"""What a user can see: admins see everything; everyone else sees their own devices, those assigned
to their effective groups, the personal devices of the direct members of groups that share them, and
the unassigned ones when a direct group allows it (see the groups spec)."""
from __future__ import annotations

from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session, object_session

from .groups import direct_groups_stmt, effective_groups_stmt
from .models import Device, Group, User, UserGroup


def _visible(stmt, me: User):
    if me.is_admin:
        return stmt
    effective = effective_groups_stmt(me.id)
    sharing = select(Group.id).where(Group.id.in_(effective), Group.share_member_devices.is_(True))
    member_ids = select(UserGroup.user_id).where(UserGroup.group_id.in_(sharing))
    sees_unassigned = exists().where(Group.id.in_(direct_groups_stmt(me.id)), Group.sees_unassigned.is_(True))
    return stmt.where(or_(
        Device.user_id == me.id,
        Device.group_id.in_(effective),
        and_(Device.group_id.is_(None), Device.user_id.in_(member_ids)),
        and_(Device.group_id.is_(None), Device.user_id.is_(None), sees_unassigned),
    ))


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
    """Same rules as the statements above, for one loaded device (a single query)."""
    if me.is_admin or dev.user_id == me.id:
        return True
    db = object_session(me) or object_session(dev)
    return bool(db.scalar(_visible(select(Device.id), me).where(Device.id == dev.id)))
