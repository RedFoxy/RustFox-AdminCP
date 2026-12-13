"""Group memberships and inclusions: direct and effective groups, with the rules that keep them consistent."""
from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .i18n import N_, UserError
from .models import Group, GroupInclude, User, UserGroup


UNASSIGNED_LABEL = N_("Not assigned")   # the virtual group of new devices and users


def direct_groups_stmt(user_id):
    """The user's direct group ids, as a subquery."""
    return select(UserGroup.group_id).where(UserGroup.user_id == user_id)


def effective_groups_stmt(user_id):
    """The user's effective group ids (direct groups plus the groups including one of them), as a subquery."""
    including = select(GroupInclude.group_id).where(GroupInclude.included_group_id.in_(direct_groups_stmt(user_id)))
    return direct_groups_stmt(user_id).union(including)


def direct_group_ids(db: Session, user: User) -> set[int]:
    return set(db.scalars(select(UserGroup.group_id).where(UserGroup.user_id == user.id)))


def included_ids(db: Session, group_id: int) -> set[int]:
    """Groups that `group_id` includes."""
    return set(db.scalars(select(GroupInclude.included_group_id).where(GroupInclude.group_id == group_id)))


def including_ids(db: Session, group_id: int) -> set[int]:
    """Groups that include `group_id`."""
    return set(db.scalars(select(GroupInclude.group_id).where(GroupInclude.included_group_id == group_id)))


def effective_group_ids(db: Session, user: User) -> set[int]:
    """Direct groups plus the groups that include one of them."""
    direct = direct_group_ids(db, user)
    if not direct:
        return set()
    including = set(db.scalars(select(GroupInclude.group_id).where(GroupInclude.included_group_id.in_(direct))))
    return direct | including


def _name(db: Session, group_id: int) -> str:
    return db.scalar(select(Group.name).where(Group.id == group_id)) or ""


def _problem(db: Session, group_id: int, included: set[int]) -> UserError | None:
    """The rules: one level only, a group never includes itself."""
    if not included:
        return None
    if group_id in included:
        return UserError(N_("A group can't include itself"))
    if including_ids(db, group_id):
        return UserError(N_("{name} is already assigned to other groups, so it can't include any in turn"),
                         name=_name(db, group_id))
    for other in sorted(included):
        if included_ids(db, other):
            return UserError(N_("{name} already includes other groups, so it can't be included in another one"),
                             name=_name(db, other))
    return None


def inclusion_problem(db: Session, group_id: int, included: set[int]) -> str | None:
    """Why `group_id` cannot include the `included` groups (English text), or None when it can."""
    err = _problem(db, group_id, included)
    return str(err) if err else None


def repair_primary(db: Session, user_ids: set[int]) -> None:
    """Makes sure each user's primary group is one of their groups: otherwise the first one
    in alphabetical order, or None when the user has no group."""
    db.flush()
    for uid in user_ids:
        user = db.get(User, uid)
        if user is None:
            continue
        ids = set(db.scalars(select(UserGroup.group_id).where(UserGroup.user_id == uid)))
        if user.primary_group_id not in ids:
            user.primary_group_id = db.scalar(
                select(Group.id).where(Group.id.in_(ids)).order_by(Group.name).limit(1)) if ids else None
        db.expire(user, ["groups"])
    db.flush()


def set_user_groups(db: Session, user: User, group_ids: set[int], primary_id: int | None) -> None:
    """Replaces the user's memberships. The primary group must be one of them: otherwise the first
    group in alphabetical order is used (None when there are no groups)."""
    db.execute(delete(UserGroup).where(UserGroup.user_id == user.id))
    for gid in group_ids:
        db.add(UserGroup(user_id=user.id, group_id=gid))
    user.primary_group_id = primary_id if primary_id in group_ids else None
    repair_primary(db, {user.id})


def set_group_members(db: Session, group: Group, user_ids: set[int]) -> None:
    """Replaces the members of a group. Users that lose their primary group get another one."""
    current = set(db.scalars(select(UserGroup.user_id).where(UserGroup.group_id == group.id)))
    for uid in current - user_ids:
        db.execute(delete(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id))
    for uid in user_ids - current:
        db.add(UserGroup(user_id=uid, group_id=group.id))
    repair_primary(db, current | user_ids)


def delete_group(db: Session, group: Group) -> None:
    """Deletes a group (memberships and inclusions go with it) and gives its members a new primary group."""
    members = set(db.scalars(select(UserGroup.user_id).where(UserGroup.group_id == group.id)))
    db.delete(group)
    db.flush()
    for uid in members:
        user = db.get(User, uid)
        if user is not None:
            db.refresh(user)   # primary_group_id was nulled by the database
    repair_primary(db, members)


def set_included(db: Session, group: Group, included: set[int]) -> None:
    """Replaces the groups included by `group`; raises UserError when the combination is not allowed."""
    err = _problem(db, group.id, included)
    if err is not None:
        raise err
    db.execute(delete(GroupInclude).where(GroupInclude.group_id == group.id))
    for gid in included:
        db.add(GroupInclude(group_id=group.id, included_group_id=gid))
    db.flush()


def is_unassigned(dev) -> bool:
    """A device with no group and no owner."""
    return dev.group_id is None and dev.user_id is None


def primary_group(db: Session, user: User) -> Group | None:
    return db.get(Group, user.primary_group_id) if user.primary_group_id else None
