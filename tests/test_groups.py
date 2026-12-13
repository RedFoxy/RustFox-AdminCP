import sqlite3

import pytest

from app import db as app_db
from app import groups
from app.i18n import UserError
from app.models import Group, GroupInclude, User, UserGroup
from conftest import make_user


def mk_group(db, name, **kw):
    g = Group(name=name, **kw)
    db.add(g)
    db.commit()
    return g


def include(db, group, included):
    db.add(GroupInclude(group_id=group.id, included_group_id=included.id))
    db.commit()


def test_effective_groups_include_client_groups(db):
    tecnici, a, b, c = (mk_group(db, n) for n in ("tecnici", "clienteA", "clienteB", "clienteC"))
    include(db, a, tecnici)
    include(db, c, tecnici)
    red = make_user(db, "red", admin=False, group_id=tecnici.id)
    assert groups.effective_group_ids(db, red) == {tecnici.id, a.id, c.id}
    assert groups.direct_group_ids(db, red) == {tecnici.id}
    assert groups.included_ids(db, a.id) == {tecnici.id}
    assert groups.including_ids(db, tecnici.id) == {a.id, c.id}
    nobody = make_user(db, "nobody", admin=False)
    assert groups.effective_group_ids(db, nobody) == set()


def test_inclusion_one_level_only(db):
    tecnici, a, b = (mk_group(db, n) for n in ("tecnici", "clienteA", "clienteB"))
    include(db, a, tecnici)
    assert groups.inclusion_problem(db, tecnici.id, {b.id})
    assert groups.inclusion_problem(db, b.id, {a.id})
    assert groups.inclusion_problem(db, b.id, {b.id})
    assert groups.inclusion_problem(db, b.id, {tecnici.id}) is None
    assert groups.inclusion_problem(db, b.id, set()) is None
    assert "tecnici" in groups.inclusion_problem(db, tecnici.id, {b.id})
    assert "clienteA" in groups.inclusion_problem(db, b.id, {a.id})


def test_set_included_replaces_and_rejects(db):
    tecnici, a, b = (mk_group(db, n) for n in ("tecnici", "clienteA", "clienteB"))
    groups.set_included(db, a, {tecnici.id})
    db.commit()
    assert groups.included_ids(db, a.id) == {tecnici.id}
    groups.set_included(db, a, set())
    db.commit()
    assert groups.included_ids(db, a.id) == set()
    groups.set_included(db, a, {tecnici.id})
    db.commit()
    with pytest.raises(UserError):
        groups.set_included(db, tecnici, {b.id})
    assert groups.included_ids(db, tecnici.id) == set()


def test_primary_group_follows_membership(db):
    a, b, c = (mk_group(db, n) for n in ("a", "b", "c"))
    u = make_user(db, "u", admin=False)
    groups.set_user_groups(db, u, {a.id, b.id}, primary_id=b.id)
    db.commit()
    assert u.primary_group_id == b.id
    assert [g.name for g in u.groups] == ["a", "b"]
    groups.set_user_groups(db, u, {a.id, c.id}, primary_id=b.id)
    db.commit()
    assert u.primary_group_id == a.id   # first in alphabetical order
    groups.set_user_groups(db, u, set(), primary_id=None)
    db.commit()
    assert u.primary_group_id is None
    assert u.groups == []
    assert groups.primary_group(db, u) is None


def test_set_group_members_fixes_primary(db):
    a, b = mk_group(db, "a"), mk_group(db, "b")
    u = make_user(db, "u", admin=False)
    groups.set_user_groups(db, u, {a.id, b.id}, primary_id=a.id)
    db.commit()
    groups.set_group_members(db, a, set())
    db.commit()
    assert u.primary_group_id == b.id
    groups.set_group_members(db, b, set())
    db.commit()
    assert u.primary_group_id is None
    v = make_user(db, "v", admin=False)
    groups.set_group_members(db, a, {v.id})
    db.commit()
    assert v.primary_group_id == a.id
    assert groups.primary_group(db, v).id == a.id


def test_is_unassigned():
    class Dev:
        def __init__(self, group_id, user_id):
            self.group_id, self.user_id = group_id, user_id
    assert groups.is_unassigned(Dev(None, None))
    assert not groups.is_unassigned(Dev(1, None))
    assert not groups.is_unassigned(Dev(None, 1))


def test_deleting_group_cascades_memberships_and_inclusions(db):
    tecnici, a = mk_group(db, "tecnici"), mk_group(db, "a")
    u = make_user(db, "u", admin=False, group_id=tecnici.id)
    include(db, a, tecnici)
    db.delete(tecnici)
    db.commit()
    db.refresh(u)
    assert u.primary_group_id is None
    assert db.query(UserGroup).count() == 0
    assert db.query(GroupInclude).count() == 0


def _old_schema(path):
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name VARCHAR(64) UNIQUE, note VARCHAR(255) DEFAULT '',
                         created_at DATETIME);
    CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(64) UNIQUE, password_hash VARCHAR(255),
                        group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL);
    INSERT INTO groups (id, name) VALUES (1, 'old1'), (2, 'old2');
    INSERT INTO users (id, username, password_hash, group_id) VALUES
        (1, 'a', 'x', 1), (2, 'b', 'x', 2), (3, 'c', 'x', NULL);
    """)
    con.commit()
    con.close()


def test_migration_moves_single_group_once(tmp_path, monkeypatch):
    monkeypatch.setattr(app_db, "_engine", app_db._engine)
    monkeypatch.setattr(app_db, "_SessionLocal", app_db._SessionLocal)
    path = tmp_path / "old.db"
    _old_schema(path)
    url = f"sqlite:///{path}"
    app_db.init_engine(url)
    app_db.init_engine(url)   # second start: nothing is duplicated
    with app_db.SessionLocal() as s:
        assert sorted((r.user_id, r.group_id) for r in s.query(UserGroup)) == [(1, 1), (2, 2)]
        assert {u.username: u.primary_group_id for u in s.query(User)} == {"a": 1, "b": 2, "c": None}
        assert [g.share_member_devices for g in s.query(Group).order_by(Group.id)] == [True, True]
        s.add(Group(name="new"))
        s.commit()
    app_db.init_engine(url)   # restart after the new group: it must not be switched on
    with app_db.SessionLocal() as s:
        assert s.query(Group).filter_by(name="new").one().share_member_devices is False
        assert s.query(UserGroup).count() == 2
    app_db._engine.dispose()


def test_delete_group_repairs_primary(db):
    a, b = mk_group(db, "a"), mk_group(db, "b")
    u = make_user(db, "u", admin=False)
    groups.set_user_groups(db, u, {a.id, b.id}, primary_id=a.id)
    db.commit()
    groups.delete_group(db, a)
    db.commit()
    assert u.primary_group_id == b.id
    assert groups.direct_group_ids(db, u) == {b.id}
    groups.delete_group(db, b)
    db.commit()
    assert u.primary_group_id is None
