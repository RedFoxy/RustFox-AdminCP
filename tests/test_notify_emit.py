"""The notification queue: events.emit() and the points that call it."""
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from app import events, ipguard, notify_rules
from app.db import utcnow
from app.config import get_settings
from app.models import Device, Group, NotifyOutbox, NotifyRule, User, UserGroup
from conftest import DEV, USER_PW, make_user

pytestmark = pytest.mark.usefixtures("mail_on")   # email rows exist only with email set up


def rule(db, event, group=None, email=False, telegram=False, forced=False):
    db.add(NotifyRule(group_id=group.id if group else None, event=event, email=email, telegram=telegram,
                      forced=forced))
    db.commit()


def rows(db, event=None):
    q = db.query(NotifyOutbox).order_by(NotifyOutbox.id)
    if event:
        q = q.filter_by(event=event)
    return q.all()


def api_login(client, username, pw, **extra):
    return client.post("/api/login", json={"username": username, "password": pw, "id": DEV["id"],
                                           "uuid": DEV["uuid"], **extra}, headers=CLIENT_IP)


CLIENT_IP = {"X-Real-IP": "198.51.100.99"}   # an address that parses: only those are counted


def test_emit_writes_rows_for_routed_recipients(db):
    admin = make_user(db, "admin")
    rule(db, "settings.changed", email=True)
    events.emit("settings.changed", db, fields=["site_name"])
    db.commit()
    [row] = rows(db)
    assert (row.event, row.channel, row.target, row.status, row.attempts) == (
        "settings.changed", "email", str(admin.id), "pending", 0)
    assert row.via_group_id is None and row.priority is False
    payload = json.loads(row.payload)
    assert payload["fields"] == ["site_name"] and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", payload["at"])


def test_emit_one_telegram_row_per_chat(db, monkeypatch):
    make_user(db, "admin")
    g = Group(name="Tecnici", telegram_chat="-100")
    db.add(g)
    db.commit()
    from app import settings_store
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, "-1")
    settings_store.put_value(db, notify_rules.TELEGRAM_TOKEN, "123:abc")
    db.commit()
    rule(db, "settings.changed", telegram=True)
    events.emit("settings.changed", db, fields=[])
    db.commit()
    assert [(r.channel, r.target) for r in rows(db)] == [("telegram", "-1")]


def test_emit_one_email_row_per_user_with_a_group_source_first(db):
    t = Group(name="Tecnici")
    db.add(t)
    db.commit()
    u = make_user(db, "tec", admin=False)
    db.add(UserGroup(user_id=u.id, group_id=t.id))
    admin = make_user(db, "admin")
    admin.notify_all = True
    db.add(UserGroup(user_id=admin.id, group_id=t.id))
    db.commit()
    rule(db, "settings.changed", email=True)
    rule(db, "settings.changed", group=t, email=True)
    t.notify_server = "custom"
    db.commit()
    events.emit("settings.changed", db, fields=[])
    db.commit()
    got = {r.target: r.via_group_id for r in rows(db)}
    assert got == {str(u.id): t.id, str(admin.id): t.id}


def test_emit_rejects_unknown_name(db):
    with pytest.raises(KeyError):
        events.emit("nope", db)
    with pytest.raises(KeyError):
        events.emit("nope")


def test_emit_without_session_commits_on_its_own(db):
    make_user(db, "admin")
    rule(db, "settings.changed", email=True)
    events.emit("settings.changed", fields=[])
    assert len(rows(db)) == 1


def test_routing_error_is_logged_and_the_session_stays_usable(db, monkeypatch, caplog):
    monkeypatch.setattr(notify_rules, "route", lambda *a, **k: 1 / 0)
    make_user(db, "admin")
    events.emit("settings.changed", db, fields=[])
    assert "settings.changed" in caplog.text
    assert db.query(User).count() == 1   # the session still works
    db.commit()


def test_database_error_in_the_queue_rolls_back_only_the_savepoint(db, monkeypatch):
    make_user(db, "admin")
    db.add(Group(name="pending work"))
    # a chat of None breaks the NOT NULL target when the row is flushed
    monkeypatch.setattr(notify_rules, "route", lambda *a, **k: notify_rules.Routing(chats={None}))
    events.emit("settings.changed", db, fields=[])
    db.commit()
    assert db.query(Group).filter_by(name="pending work").count() == 1
    assert rows(db) == []


def test_routing_error_does_not_break_login(client, db, monkeypatch):
    make_user(db, "tec", USER_PW, admin=False, totp=False)
    monkeypatch.setattr(notify_rules, "route", lambda *a, **k: 1 / 0)
    r = api_login(client, "tec", "wrong password here")
    assert r.json() == {"error": "Wrong username or password"}
    assert api_login(client, "tec", USER_PW).json()["type"] == "access_token"


def test_failed_client_login_emits_user_event_and_unknown_user_emits_security(client, db):
    make_user(db, "admin")
    make_user(db, "tec", USER_PW, admin=False, totp=False)
    rule(db, "user.login_failed", email=True)
    rule(db, "security.login_failed_unknown", email=True)
    api_login(client, "tec", "wrong password here")
    api_login(client, "ghost", "wrong password here")
    [u] = rows(db, "user.login_failed")
    assert json.loads(u.payload)["username"] == "tec"
    [g] = rows(db, "security.login_failed_unknown")
    assert json.loads(g.payload)["username"] == "ghost"
    assert "password" not in u.payload and "password" not in g.payload


def test_captcha_attempts_are_not_login_failures(db):
    from app.security import record_attempt
    make_user(db, "admin")
    rule(db, "security.login_failed_unknown", email=True)
    record_attempt(db, "admin", "ghost", "1.2.3.4", False, "captcha")
    db.commit()
    assert rows(db, "security.login_failed_unknown") == []


def test_user_locked_event(client, db):
    make_user(db, "admin")
    make_user(db, "tec", USER_PW, admin=False, totp=False)
    rule(db, "user.locked", email=True)
    for _ in range(get_settings().max_fail_per_user):
        api_login(client, "tec", "wrong password here")
    [r] = rows(db, "user.locked")
    assert json.loads(r.payload)["username"] == "tec"


def test_ip_blocked_emitted_once_at_threshold(client, db):
    make_user(db, "admin")
    rule(db, "security.ip_blocked", email=True)
    n = get_settings().ip_max_fail
    for i in range(n - 1):
        api_login(client, f"ghost{i}", "x")
    assert rows(db, "security.ip_blocked") == []
    api_login(client, "ghost-last", "x")
    assert api_login(client, "ghost-more", "x").status_code == 403   # banned now: no second event
    api_login(client, "ghost-more2", "x")
    [r] = rows(db, "security.ip_blocked")
    assert "ip" in json.loads(r.payload)


def test_new_device_and_assignment_events(client, db):
    make_user(db, "admin")
    tec = make_user(db, "tec", USER_PW, admin=False, totp=False)
    rule(db, "device.new", email=True)
    rule(db, "device.assigned", email=True)
    r = client.post("/api/sysinfo", json={**DEV, "hostname": "pc1"})
    assert r.text == "SYSINFO_UPDATED"
    [n] = rows(db, "device.new")
    assert json.loads(n.payload)["rd_id"] == DEV["id"]
    client.post("/api/sysinfo", json={**DEV, "hostname": "pc1"})   # a second report is not a new device
    assert len(rows(db, "device.new")) == 1
    assert api_login(client, "tec", USER_PW).json()["type"] == "access_token"
    [a] = rows(db, "device.assigned")
    assert json.loads(a.payload)["user"] == "tec" and db.query(Device).one().user_id == tec.id
    api_login(client, "tec", USER_PW)
    assert len(rows(db, "device.assigned")) == 1   # only the first owner


def test_uuid_mismatch_and_alarm_and_connection_events(client, db):
    make_user(db, "admin")
    for ev in ("api.uuid_mismatch", "device.alarm", "device.connection"):
        rule(db, ev, email=True)
    client.post("/api/sysinfo", json={**DEV, "hostname": "pc1"})
    client.post("/api/sysinfo", json={"id": DEV["id"], "uuid": "b3RoZXI="})
    assert len(rows(db, "api.uuid_mismatch")) == 1
    client.post("/api/audit/alarm", json={**DEV, "typ": 1, "info": "x", "nonce": "n1"})
    assert len(rows(db, "device.alarm")) == 1
    client.post("/api/audit/conn", json={**DEV, "action": "new", "conn_id": 1, "ip": "9.9.9.9", "nonce": "n2"})
    assert len(rows(db, "device.connection")) == 1


def test_bad_request_events(client, db):
    make_user(db, "admin")
    rule(db, "security.bad_request", email=True)
    client.post("/api/login", content=b"[1]")
    assert len(rows(db, "security.bad_request")) == 1
    ipguard.reset()   # same address: the next notice would wait for the end of the window
    client.post("/api/currentUser", headers={"Authorization": "Bearer nonsense"})
    assert len(rows(db, "security.bad_request")) == 2


def test_new_admin_and_settings_events(client, db):
    from conftest import admin_login, get_csrf
    make_user(db, "admin")
    other = make_user(db, "other", USER_PW, admin=False, totp=False)
    rule(db, "security.new_admin", email=True)
    admin_login(client, db)
    page = client.get(f"/admin/users/{other.id}")
    r = client.post(f"/admin/users/{other.id}", data={"csrf": get_csrf(page.text), "is_admin": "1", "active": "1",
                                                        "email": other.email}, follow_redirects=False)
    assert r.status_code == 303
    got = rows(db, "security.new_admin")
    assert {json.loads(r.payload)["username"] for r in got} == {"other"} and len(got) == 2   # both administrators


def test_every_catalog_event_has_an_emit_site():
    source = "\n".join(p.read_text() for p in Path(events.__file__).parent.glob("*.py") if p.name != "events.py")
    missing = [n for n in events.CATALOG if not re.search(r'emit\(\s*"%s"' % re.escape(n), source)]
    assert missing == []


def test_bad_request_only_for_unknown_tokens_not_expired_or_revoked(client, db):
    from datetime import timedelta
    from app.db import utcnow
    from app.models import ClientToken
    from app.security import token_hash
    u = make_user(db, "tec", USER_PW, admin=False, totp=False)
    rule(db, "security.bad_request", email=True)
    make_user(db, "admin")
    now = utcnow()
    db.add(ClientToken(token_hash=token_hash("expired-token"), user_id=u.id, rd_id="1", uuid="u",
                       expires_at=now - timedelta(days=1), last_used_at=now - timedelta(days=2)))
    db.add(ClientToken(token_hash=token_hash("revoked-token"), user_id=u.id, rd_id="2", uuid="u",
                       revoked=True, expires_at=now + timedelta(days=1), last_used_at=now))
    db.commit()
    for tok in ("expired-token", "revoked-token"):
        assert client.post("/api/currentUser", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert rows(db, "security.bad_request") == []
    client.post("/api/currentUser", headers={"Authorization": "Bearer nonsense"})
    assert len(rows(db, "security.bad_request")) == 1
    ipguard.reset()
    client.post("/api/currentUser", headers={"Authorization": "Bearer " + "x" * 300})
    assert len(rows(db, "security.bad_request")) == 2


def test_bad_request_notice_once_per_window_per_address(client, db, monkeypatch):
    import os
    make_user(db, "admin")
    rule(db, "security.bad_request", email=True)
    for _ in range(3):
        client.post("/api/login", content=b"[1]")
    assert len(rows(db, "security.bad_request")) == 1
    assert Path(os.environ["SECURITY_LOG_FILE"]).read_text() == ""   # the security log holds bans, not attempts
    later = utcnow() + timedelta(minutes=get_settings().ip_window_minutes + 1)
    monkeypatch.setattr(ipguard, "utcnow", lambda: later)   # as if the window had ended
    client.post("/api/login", content=b"[1]")
    assert len(rows(db, "security.bad_request")) == 2


def test_unknown_user_name_is_masked_in_the_notification(client, db):
    make_user(db, "admin")
    rule(db, "security.login_failed_unknown", email=True)
    api_login(client, "ghost", "x")
    ipguard.reset()   # one notice per address and window
    api_login(client, "MySecretPassword2026!", "x")
    names = [json.loads(r.payload)["username"] for r in rows(db, "security.login_failed_unknown")]
    assert names[0] == "ghost"
    assert names[1] == "mys…6!" and "secret" not in names[1].lower()
