"""Per-group notification preferences in the profile (account page)."""
from app import config, notify_rules
from app.models import Device, Group, GroupInclude, NotifyRule, User, UserGroup, UserNotifyOptout
from conftest import admin_login, get_csrf, make_user

MAIL = {"smtp_host": "smtp.example.com", "smtp_from": "RustFox <noreply@example.com>"}


def mk_group(db, name, **kw):
    g = Group(name=name, **kw)
    db.add(g)
    db.commit()
    return g


def rule(db, group, event, email=True, forced=False):
    db.add(NotifyRule(group_id=group.id if group else None, event=event, email=email, telegram=False,
                      forced=forced))
    db.commit()


class World:
    """Red is in "Tecnici 1" (assigned to clients A and C) and "Notifiche di sistema 1"."""

    def __init__(self, db):
        self.t1 = mk_group(db, "Tecnici 1", notify_server="custom", notify_device="custom")
        self.sys1 = mk_group(db, "Notifiche di sistema 1", notify_server="custom")
        self.a, self.c = mk_group(db, "Cliente A"), mk_group(db, "Cliente C")
        for cl in (self.a, self.c):
            db.add(GroupInclude(group_id=cl.id, included_group_id=self.t1.id))
        self.red = make_user(db, "red", admin=False)
        db.add_all([UserGroup(user_id=self.red.id, group_id=self.t1.id),
                    UserGroup(user_id=self.red.id, group_id=self.sys1.id)])
        db.commit()
        rule(db, self.t1, "device.alarm")
        rule(db, self.t1, "settings.changed")
        rule(db, self.sys1, "settings.changed")
        rule(db, self.sys1, "security.ip_blocked")


def login(client, db, name="red"):
    admin_login(client, db, name)
    return get_csrf(client.get("/admin/").text)


def key(s):
    return (s.via_group_id, s.target_group_id, s.event)


def test_profile_lists_sources_grouped_by_group_and_client(db):
    w = World(db)
    got = {key(s) for s in notify_rules.user_email_sources(db, w.red)}
    assert got == {(w.t1.id, w.a.id, "device.alarm"), (w.t1.id, w.c.id, "device.alarm"),
                   (w.t1.id, w.t1.id, "device.alarm"), (w.t1.id, None, "device.alarm"),
                   (w.t1.id, None, "settings.changed"), (w.sys1.id, None, "settings.changed"),
                   (w.sys1.id, None, "security.ip_blocked")}
    s = next(s for s in notify_rules.user_email_sources(db, w.red) if s.target_group_id == w.a.id)
    assert (s.via_name, s.target_name, s.forced, s.enabled) == ("Tecnici 1", "Cliente A", False, True)


def test_sources_match_route(db, mail_on):
    w = World(db)
    dev = Device(rd_id="555", group_id=w.a.id)
    db.add(dev)
    db.commit()
    for event, data in (("device.alarm", {"rd_id": "555"}), ("settings.changed", {})):
        routed = notify_rules.route(db, event, data).emails[w.red.id]
        listed = {(s.via_group_id, s.target_group_id) for s in notify_rules.user_email_sources(db, w.red)
                  if s.event == event}
        assert routed <= listed


def test_admin_general_rules_and_disabled_sections(db):
    w = World(db)
    boss = make_user(db, "boss", admin=True)
    rule(db, None, "settings.changed")
    assert (None, None, "settings.changed") in {key(s) for s in notify_rules.user_email_sources(db, boss)}
    assert not {key(s) for s in notify_rules.user_email_sources(db, w.red) if s.via_group_id is None}
    w.t1.notify_device = "off"
    db.commit()
    assert "device.alarm" not in {s.event for s in notify_rules.user_email_sources(db, w.red)}


def test_optout_saved_per_group_and_client(client, db):
    config.apply_overrides(MAIL)
    w = World(db)
    dev_a, dev_c = Device(rd_id="555", group_id=w.a.id), Device(rd_id="556", group_id=w.c.id)
    db.add_all([dev_a, dev_c])
    db.commit()
    csrf = login(client, db)
    page = client.get("/admin/account").text
    assert "Cliente A" in page and f"o.{w.t1.id}.{w.a.id}.device.alarm" in page
    data = {"csrf": csrf}
    for s in notify_rules.user_email_sources(db, w.red):
        if not (s.target_group_id == w.a.id):
            data[f"o.{s.via_group_id or 0}.{s.target_group_id or 0}.{s.event}"] = "1"
    r = client.post("/admin/account/notifications", data=data, follow_redirects=False)
    assert r.status_code == 303
    assert notify_rules.route(db, "device.alarm", {"rd_id": "555"}).emails.get(w.red.id) is None
    assert notify_rules.route(db, "device.alarm", {"rd_id": "556"}).emails[w.red.id] == {(w.t1.id, w.c.id)}


def test_profile_optout_suppresses_one_source_only_in_route(client, db):
    config.apply_overrides(MAIL)
    w = World(db)
    csrf = login(client, db)
    data = {"csrf": csrf}
    for s in notify_rules.user_email_sources(db, w.red):
        if not (s.event == "settings.changed" and s.via_group_id == w.t1.id):
            data[f"o.{s.via_group_id or 0}.{s.target_group_id or 0}.{s.event}"] = "1"
    client.post("/admin/account/notifications", data=data)
    assert notify_rules.route(db, "settings.changed", {}).emails == {w.red.id: {(w.sys1.id, None)}}


def test_saving_twice_then_enabling_leaves_no_rows(client, db):
    config.apply_overrides(MAIL)
    w = World(db)
    csrf = login(client, db)
    for _ in range(2):
        client.post("/admin/account/notifications", data={"csrf": csrf})
    assert db.query(UserNotifyOptout).filter_by(user_id=w.red.id, event="settings.changed",
                                                via_group_id=w.sys1.id).count() == 1
    data = {"csrf": csrf}
    for s in notify_rules.user_email_sources(db, w.red):
        data[f"o.{s.via_group_id or 0}.{s.target_group_id or 0}.{s.event}"] = "1"
    client.post("/admin/account/notifications", data=data)
    assert db.query(UserNotifyOptout).filter_by(user_id=w.red.id).count() == 0


def test_forced_entries_cannot_be_disabled(client, db):
    config.apply_overrides(MAIL)
    w = World(db)
    db.query(NotifyRule).filter_by(group_id=w.t1.id, event="device.alarm").one().forced = True
    db.commit()
    csrf = login(client, db)
    page = client.get("/admin/account").text
    assert "Required, set by an administrator" in page
    client.post("/admin/account/notifications", data={"csrf": csrf})
    assert db.query(UserNotifyOptout).filter_by(user_id=w.red.id, event="device.alarm").count() == 0
    assert db.query(UserNotifyOptout).filter_by(user_id=w.red.id, event="settings.changed").count() == 2


def test_user_cannot_edit_someone_elses_preferences(client, db):
    config.apply_overrides(MAIL)
    w = World(db)
    other = make_user(db, "other", admin=False)
    csrf = login(client, db)
    client.post("/admin/account/notifications", data={"csrf": csrf, "user_id": str(other.id)})
    assert db.query(UserNotifyOptout).filter_by(user_id=other.id).count() == 0
    assert db.query(UserNotifyOptout).filter_by(user_id=w.red.id).count() > 0


def test_notify_all_sees_a_notice_and_unconfigured_mail_a_warning(client, db):
    boss = make_user(db, "boss", admin=True)
    boss.notify_all = True
    db.commit()
    login(client, db, "boss")
    page = client.get("/admin/account").text
    assert "You get every notification by email" in page and 'name="o.' not in page
    assert "set up on this server" in page


def test_personal_and_unassigned_devices_have_their_own_subtitle(client, db):
    config.apply_overrides(MAIL)
    World(db)
    login(client, db)
    page = client.get("/admin/account").text
    assert "Personal or unassigned devices" in page
    # the events that aren't about a device come before any subtitle
    assert page.index("Settings changed") < page.index("Personal or unassigned devices")


def _profile_all_but(client, db, csrf, user, skip):
    data = {"csrf": csrf}
    for s in notify_rules.user_email_sources(db, user):
        name = f"o.{s.via_group_id or 0}.{s.target_group_id or 0}.{s.event}"
        if name != skip:
            data[name] = "1"
    r = client.post("/admin/account/notifications", data=data, follow_redirects=False)
    assert r.headers["location"] == "/admin/account?m=saved"


def test_admin_optouts_through_route_for_a_group_and_for_no_group(client, db, mail_on):
    boss = make_user(db, "boss")
    g = mk_group(db, "Cliente A")
    rule(db, None, "device.alarm")
    db.add_all([Device(rd_id="1", group_id=g.id), Device(rd_id="2")])   # in a group / nobody's
    db.commit()
    csrf = login(client, db, "boss")
    routed = lambda rd: notify_rules.route(db, "device.alarm", {"rd_id": rd}).emails.get(boss.id)
    assert routed("1") == {(None, g.id)} and routed("2") == {(None, None)}
    _profile_all_but(client, db, csrf, boss, f"o.0.{g.id}.device.alarm")
    assert routed("1") is None and routed("2") == {(None, None)}
    _profile_all_but(client, db, csrf, boss, "o.0.0.device.alarm")
    assert routed("1") == {(None, g.id)} and routed("2") is None


def test_nothing_to_save_does_not_say_saved(client, db):
    w = World(db)
    csrf = login(client, db)
    r = client.post("/admin/account/notifications", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/admin/account"   # email isn't set up
    assert db.query(UserNotifyOptout).filter_by(user_id=w.red.id).count() == 0
    boss = make_user(db, "boss")
    boss.notify_all = True
    db.commit()
    config.apply_overrides(MAIL)
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app, headers={"Origin": "http://testserver"}) as c2:
        csrf = login(c2, db, "boss")
        r = c2.post("/admin/account/notifications", data={"csrf": csrf}, follow_redirects=False)
        assert r.headers["location"] == "/admin/account"   # they get everything anyway
