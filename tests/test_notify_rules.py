"""Notification catalog, rules and routing (who receives which event, on which channel)."""
import sqlite3

import pytest

from app import db as app_db
from app import events, notify_rules, settings_store
from app.models import Device, Group, GroupInclude, NotifyRule, User, UserGroup, UserNotifyOptout
from conftest import make_user

pytestmark = pytest.mark.usefixtures("mail_on")   # email rows exist only with email set up


SPEC_EVENTS = {
    "device.new", "device.assigned", "device.alarm", "device.connection", "user.login_failed", "user.locked",
    "security.login_failed_unknown", "security.bad_request", "security.download_code_failed",
    "security.ip_blocked", "security.new_admin", "settings.changed", "api.device_rejected", "api.uuid_mismatch",
    "clients.official_available", "clients.official_fetched", "clients.official_failed", "clients.uploaded",
    "clients.published", "clients.deleted", "clients.update_key_rotated", "delivery.test_failed",
    "notify.email_failed", "notify.telegram_failed", "admincp.update_available",
}


def mk_group(db, name, **kw):
    g = Group(name=name, **kw)
    db.add(g)
    db.commit()
    return g


def include(db, group, *included):
    for inc in included:
        db.add(GroupInclude(group_id=group.id, included_group_id=inc.id))
    db.commit()


def join(db, user, *groups):
    for g in groups:
        db.add(UserGroup(user_id=user.id, group_id=g.id))
    db.commit()


def rule(db, group, event, email=False, telegram=False, forced=False):
    db.add(NotifyRule(group_id=group.id if group else None, event=event, email=email, telegram=telegram,
                      forced=forced))
    db.commit()


def device(db, rd_id, group=None, owner=None):
    d = Device(rd_id=rd_id, group_id=group.id if group else None, user_id=owner.id if owner else None)
    db.add(d)
    db.commit()
    return d


class World:
    """The spec example: Red in "Tecnici 1" and "Notifiche di sistema 1", Black in "Tecnici 2" and
    "Segnalazione violazioni"; Tecnici 1 assigned to clients A, C, D, Tecnici 2 to A, B, E."""

    def __init__(self, db):
        self.t1 = mk_group(db, "Tecnici 1")
        self.t2 = mk_group(db, "Tecnici 2")
        self.sys1 = mk_group(db, "Notifiche di sistema 1")
        self.viol = mk_group(db, "Segnalazione violazioni")
        self.a, self.b, self.c, self.d, self.e = (mk_group(db, f"Cliente {x}") for x in "ABCDE")
        include(db, self.a, self.t1, self.t2)
        include(db, self.b, self.t2)
        include(db, self.c, self.t1)
        include(db, self.d, self.t1)
        include(db, self.e, self.t2)
        self.red = make_user(db, "red", admin=False, totp=False)
        self.black = make_user(db, "black", admin=False, totp=False)
        join(db, self.red, self.t1, self.sys1)
        join(db, self.black, self.t2, self.viol)
        self.anna = make_user(db, "anna", admin=False, totp=False)   # a user of client A
        join(db, self.anna, self.a)


@pytest.fixture
def w(db):
    return World(db)


def custom(db, group, section="device"):
    setattr(group, f"notify_{section}", "custom")
    db.commit()


def test_catalog_names_match_spec():
    assert set(events.CATALOG) == SPEC_EVENTS
    for name, ev in events.CATALOG.items():
        assert ev.name == name and ev.label
        assert ev.section == ("device" if name.startswith(("device.", "user.")) else "server")
        assert ev.subject == ("device" if name.startswith("device.") else "user" if name.startswith("user.")
                              else None)
    assert events.CATALOG["notify.email_failed"].channels == {"telegram"}
    assert events.CATALOG["notify.telegram_failed"].channels == {"email"}
    assert events.CATALOG["device.alarm"].channels == {"email", "telegram"}


def test_device_event_goes_only_to_device_group_and_included(db, w):
    dev = device(db, "111", group=w.b)
    for g in (w.t1, w.t2):
        custom(db, g)
        rule(db, g, "device.alarm", email=True)
    r = notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id})
    assert w.black.id in r.emails and w.red.id not in r.emails
    assert r.emails[w.black.id] == {(w.t2.id, w.b.id)}
    assert notify_rules.recipient_groups(db, "device.alarm", {"rd_id": "111"}) == [(w.b, w.b.id), (w.t2, w.b.id)]


def test_client_group_off_but_included_technicians_still_get_it(db, w):
    dev = device(db, "222", group=w.a)
    custom(db, w.t1)
    rule(db, w.t1, "device.alarm", email=True)
    rule(db, w.a, "device.alarm", email=True)   # ignored: the section of client A is off
    r = notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id})
    assert r.emails == {w.red.id: {(w.t1.id, w.a.id)}}
    assert w.anna.id not in r.emails


def test_custom_replaces_general_for_that_section_only(db, w):
    dev = device(db, "333", group=w.c)
    rule(db, None, "device.alarm", email=True)
    rule(db, None, "device.connection", email=True)
    rule(db, None, "settings.changed", email=True)
    w.t1.notify_device = "custom"
    w.t1.notify_server = "general"
    db.commit()
    rule(db, w.t1, "device.alarm", email=True)   # custom: only this one for devices
    assert notify_rules.rule_for(db, w.t1, "device.connection") == notify_rules.Rule(False, False, False)
    assert notify_rules.rule_for(db, w.t1, "device.alarm") == notify_rules.Rule(True, False, False)
    assert notify_rules.rule_for(db, w.t1, "settings.changed") == notify_rules.Rule(True, False, False)
    assert notify_rules.rule_for(db, w.t2, "settings.changed") is None
    assert notify_rules.rule_for(db, None, "device.alarm") == notify_rules.Rule(True, False, False)
    assert notify_rules.rule_for(db, None, "user.locked") == notify_rules.Rule(False, False, False)
    assert w.red.id in notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id}).emails
    assert w.red.id not in notify_rules.route(db, "device.connection", {"rd_id": dev.rd_id}).emails
    assert w.red.id in notify_rules.route(db, "settings.changed", {}).emails
    assert w.black.id not in notify_rules.route(db, "settings.changed", {}).emails


def test_group_chat_or_general_chat_without_duplicates(db, w):
    settings_store.put_value(db, "notify.telegram_chat", "-999")
    settings_store.put_value(db, "notify.telegram_token", "123:abc")
    db.commit()
    assert notify_rules.telegram_settings(db) == ("123:abc", "-999")
    dev = device(db, "444", group=w.a)
    for g in (w.t1, w.t2):
        g.telegram_chat = "-100"
        custom(db, g)
        rule(db, g, "device.alarm", telegram=True)
    assert notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id}).chats == {"-100"}
    assert notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id}).emails == {}
    # a group without its own chat uses the general one
    custom(db, w.a)
    rule(db, w.a, "device.alarm", telegram=True)
    assert notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id}).chats == {"-100", "-999"}
    # the general rule sends to the general chat too, once
    rule(db, None, "device.connection", telegram=True)
    for g in (w.t1, w.t2):
        rule(db, g, "device.connection", telegram=True)
    assert notify_rules.route(db, "device.connection", {"rd_id": dev.rd_id}).chats == {"-100", "-999"}


def test_no_bot_token_means_no_telegram_at_all(db, w):
    settings_store.put_value(db, "notify.telegram_chat", "-999")
    db.commit()
    w.t1.telegram_chat = "-100"
    custom(db, w.t1, "server")
    rule(db, w.t1, "settings.changed", telegram=True)
    rule(db, None, "settings.changed", telegram=True)
    assert notify_rules.route(db, "settings.changed", {}).chats == set()
    settings_store.put_value(db, "notify.telegram_token", "123:abc")
    db.commit()
    assert notify_rules.route(db, "settings.changed", {}).chats == {"-100", "-999"}


def test_no_general_chat_means_no_general_telegram(db, w):
    rule(db, None, "settings.changed", telegram=True)
    assert notify_rules.telegram_settings(db) == ("", "")
    assert notify_rules.route(db, "settings.changed", {}).chats == set()


def test_optout_per_group_and_target_unless_forced(db, w):
    in_a, in_c = device(db, "555", group=w.a), device(db, "556", group=w.c)
    custom(db, w.t1)
    rule(db, w.t1, "device.alarm", email=True)
    db.add(UserNotifyOptout(user_id=w.red.id, via_group_id=w.t1.id, target_group_id=w.a.id, event="device.alarm"))
    db.commit()
    assert w.red.id not in notify_rules.route(db, "device.alarm", {"rd_id": in_a.rd_id}).emails
    assert notify_rules.route(db, "device.alarm", {"rd_id": in_c.rd_id}).emails == {w.red.id: {(w.t1.id, w.c.id)}}
    r = db.query(NotifyRule).filter_by(group_id=w.t1.id, event="device.alarm").one()
    r.forced = True
    db.commit()
    assert notify_rules.route(db, "device.alarm", {"rd_id": in_a.rd_id}).emails == {w.red.id: {(w.t1.id, w.a.id)}}


def test_optout_of_one_source_keeps_the_others(db, w):
    # Red gets server events from two groups: switching one off keeps the other
    for g in (w.t1, w.sys1):
        custom(db, g, "server")
        rule(db, g, "settings.changed", email=True)
    db.add(UserNotifyOptout(user_id=w.red.id, via_group_id=w.t1.id, target_group_id=None, event="settings.changed"))
    db.commit()
    assert notify_rules.route(db, "settings.changed", {}).emails == {w.red.id: {(w.sys1.id, None)}}


def test_admins_follow_general_rules_and_notify_all_gets_everything(db, w):
    boss = make_user(db, "boss", admin=True, totp=False)
    root = make_user(db, "root", admin=True, totp=False)
    root.notify_all = True
    w.red.notify_all = True   # not an admin: ignored
    db.commit()
    dev = device(db, "666", group=w.e)
    # everything off: only notify_all receives
    assert notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id}).emails == {root.id: {(None, w.e.id)}}
    assert notify_rules.route(db, "settings.changed", {}).emails == {root.id: {(None, None)}}
    rule(db, None, "device.alarm", email=True)
    r = notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id})
    assert r.emails == {boss.id: {(None, w.e.id)}, root.id: {(None, w.e.id)}}
    # admins can switch the general rules off; notify_all can't
    for u in (boss, root):
        db.add(UserNotifyOptout(user_id=u.id, via_group_id=None, target_group_id=w.e.id, event="device.alarm"))
    db.commit()
    assert notify_rules.route(db, "device.alarm", {"rd_id": dev.rd_id}).emails == {root.id: {(None, w.e.id)}}
    # notify_all is email only, and only where the event allows email
    assert notify_rules.route(db, "notify.email_failed", {}).emails == {}
    assert root.id in notify_rules.route(db, "notify.telegram_failed", {}).emails


def test_recipients_need_a_usable_email(db, w):
    custom(db, w.t2, "server")
    rule(db, w.t2, "settings.changed", email=True)
    pink = make_user(db, "pink", admin=False, totp=False, verified=False)
    gray = make_user(db, "gray", admin=False, totp=False)
    gray.email = ""
    white = make_user(db, "white", admin=False, totp=False)
    white.active = False
    db.commit()
    join(db, pink, w.t2)
    join(db, gray, w.t2)
    join(db, white, w.t2)
    assert set(notify_rules.route(db, "settings.changed", {}).emails) == {w.black.id}
    pink.verification_exempt = True
    db.commit()
    assert set(notify_rules.route(db, "settings.changed", {}).emails) == {w.black.id, pink.id}


def test_channels_limit_the_recipients(db, w):
    settings_store.put_value(db, "notify.telegram_chat", "-999")
    settings_store.put_value(db, "notify.telegram_token", "123:abc")
    db.commit()
    boss = make_user(db, "boss", admin=True, totp=False)
    for ev in ("notify.email_failed", "notify.telegram_failed"):
        rule(db, None, ev, email=True, telegram=True)
        custom(db, w.viol, "server")
        rule(db, w.viol, ev, email=True, telegram=True)
    r = notify_rules.route(db, "notify.email_failed", {})
    assert r.emails == {} and r.chats == {"-999"}
    r = notify_rules.route(db, "notify.telegram_failed", {})
    assert set(r.emails) == {boss.id, w.black.id} and r.chats == set()


def test_unassigned_device_goes_to_groups_that_see_unassigned(db, w):
    w.sys1.sees_unassigned = True
    db.commit()
    for g in (w.sys1, w.t1, w.t2):
        custom(db, g)
        rule(db, g, "device.new", email=True)
    dev = device(db, "777")
    assert notify_rules.recipient_groups(db, "device.new", {"rd_id": dev.rd_id}) == [(w.sys1, None)]
    assert notify_rules.route(db, "device.new", {"rd_id": dev.rd_id}).emails == {w.red.id: {(w.sys1.id, None)}}


def test_personal_device_goes_to_owner_sharing_groups_and_their_included(db, w):
    w.a.share_member_devices = True
    db.commit()
    dev = device(db, "888", owner=w.anna)
    got = notify_rules.recipient_groups(db, "device.alarm", {"rd_id": dev.rd_id})
    assert sorted(g.name for g, _ in got) == ["Cliente A", "Tecnici 1", "Tecnici 2"]
    assert {t for _, t in got} == {None}
    w.a.share_member_devices = False
    db.commit()
    assert notify_rules.recipient_groups(db, "device.alarm", {"rd_id": dev.rd_id}) == []


def test_user_event_goes_to_user_groups_and_their_included(db, w):
    got = notify_rules.recipient_groups(db, "user.login_failed", {"username": "anna"})
    assert sorted(g.name for g, _ in got) == ["Cliente A", "Tecnici 1", "Tecnici 2"]
    got = notify_rules.recipient_groups(db, "user.login_failed", {"username": "black"})
    assert sorted(g.name for g, _ in got) == ["Segnalazione violazioni", "Tecnici 2"]
    loner = make_user(db, "loner", admin=False, totp=False)
    assert notify_rules.recipient_groups(db, "user.locked", {"username": loner.username}) == []
    assert notify_rules.recipient_groups(db, "user.locked", {"username": "ghost"}) == []
    assert notify_rules.recipient_groups(db, "device.alarm", {"rd_id": "nope"}) == []


def test_server_event_goes_to_all_groups(db, w):
    got = notify_rules.recipient_groups(db, "settings.changed", {})
    assert {g.id for g, _ in got} == {g.id for g in db.query(Group)}
    assert {t for _, t in got} == {None}


def test_security_events_assignable_to_non_admin_group(db, w):
    custom(db, w.viol, "server")
    rule(db, w.viol, "security.login_failed_unknown", email=True)
    r = notify_rules.route(db, "security.login_failed_unknown", {"username": "nobody", "ip": "1.2.3.4"})
    assert r.emails == {w.black.id: {(w.viol.id, None)}}


def test_unknown_event_is_an_error(db):
    with pytest.raises(KeyError):
        notify_rules.route(db, "device.exploded", {})


def test_deleting_group_or_user_cascades_rules_and_optouts(db, w):
    custom(db, w.t1)
    rule(db, w.t1, "device.alarm", email=True)
    db.add(UserNotifyOptout(user_id=w.red.id, via_group_id=w.t1.id, target_group_id=w.a.id, event="device.alarm"))
    db.add(UserNotifyOptout(user_id=w.black.id, via_group_id=w.t2.id, target_group_id=w.a.id, event="device.alarm"))
    db.commit()
    db.delete(w.t1)
    db.delete(w.a)
    db.commit()
    assert db.query(NotifyRule).count() == 0
    assert db.query(UserNotifyOptout).count() == 0


def test_general_rule_is_unique_per_event(db):
    rule(db, None, "device.alarm", email=True)
    with pytest.raises(Exception):
        rule(db, None, "device.alarm", telegram=True)
    db.rollback()


def test_migration_turns_notify_all_on_for_the_oldest_admin_once(tmp_path, monkeypatch):
    monkeypatch.setattr(app_db, "_engine", app_db._engine)
    monkeypatch.setattr(app_db, "_SessionLocal", app_db._SessionLocal)
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(64) UNIQUE, password_hash VARCHAR(255),
                        is_admin BOOLEAN DEFAULT 0);
    INSERT INTO users (id, username, password_hash, is_admin) VALUES
        (1, 'plain', 'x', 0), (2, 'first', 'x', 1), (3, 'second', 'x', 1);
    """)
    con.commit()
    con.close()
    url = f"sqlite:///{path}"
    app_db.init_engine(url)
    with app_db.SessionLocal() as s:
        assert {u.username: u.notify_all for u in s.query(User)} == {"plain": False, "first": True, "second": False}
        s.query(User).filter_by(username="first").one().notify_all = False
        s.commit()
    app_db.init_engine(url)   # second start: the admin's choice stays
    with app_db.SessionLocal() as s:
        assert not any(u.notify_all for u in s.query(User))
        g = s.query(Group).first()
        assert g is None
        s.add(Group(name="new"))
        s.commit()
        g = s.query(Group).one()
        assert (g.notify_server, g.notify_device, g.telegram_chat) == ("off", "off", "")
    app_db._engine.dispose()


def test_first_admin_gets_notify_all(db, monkeypatch):
    from app import bootstrap
    import importlib
    real = importlib.reload(bootstrap)   # conftest replaces ensure_first_admin
    monkeypatch.delenv("FIRST_ADMIN_USERNAME", raising=False)
    real.ensure_first_admin(db)
    assert db.query(User).one().notify_all is True
