import pyotp

from app.models import AdminSession, AuditConn, Device, LoginAttempt, User
from app.security import ip_key
from conftest import ADMIN_PW, USER_PW, admin_login, get_csrf, get_pre, make_user
from test_api import DEV, auth, login, sysinfo, token_for


def test_client_failures_do_not_lock_admin_panel(client, db):
    make_user(db)
    for _ in range(6):
        client.post("/api/login", json={"username": "admin", "password": "wrong", "type": "account"})
    admin_login(client, db)  # gets in anyway


def test_client_lockout_applies_to_client(client, db):
    make_user(db, username="mario", pw=USER_PW, admin=False, totp=False)
    for _ in range(5):
        login(client, pw="wrong")
    assert "error" in login(client).json()


def test_ipv6_prefix_key():
    assert ip_key("2001:db8:1:2:aaaa::1") == ip_key("2001:db8:1:2:bbbb::9") == "2001:db8:1:2::/64"
    assert ip_key("1.2.3.4") == "1.2.3.4"


def test_missing_uuid_cannot_overwrite_device(client, db):
    sysinfo(client)
    client.post("/api/sysinfo", json={"id": DEV["id"], "hostname": "EVIL"})
    client.post("/api/heartbeat", json={"id": DEV["id"], "conns": [1]})
    client.post("/api/audit/conn", json={"id": DEV["id"], "action": "new", "conn_id": 1})
    db.expire_all()
    d = db.query(Device).one()
    assert d.hostname == "PC-1" and d.conns == 0
    assert db.query(AuditConn).count() == 0


def test_device_registration_rate_limited(client, db):
    for i in range(15):
        sysinfo(client, id=f"9{i:04d}", uuid=f"u{i}")
    assert db.query(Device).count() == 10
    sysinfo(client, id="77777", uuid="")
    assert db.query(Device).count() == 10


def test_totp_failures_lock_user_across_sessions(client, db):
    make_user(db)
    for _ in range(2):
        client.cookies.clear()
        pre = get_pre(client)
        client.post("/admin/login", data={"username": "admin", "password": ADMIN_PW, "pre": pre,
                                          "cf-turnstile-response": "ok"})
        csrf = get_csrf(client.get("/admin/2fa").text)
        for _ in range(3):
            client.post("/admin/2fa", data={"code": "000000", "csrf": csrf})
    db.expire_all()
    assert db.query(User).one().locked_until is not None
    assert db.query(AdminSession).count() == 0


def test_only_one_partial_session(client, db):
    make_user(db)
    for _ in range(3):
        client.cookies.clear()
        pre = get_pre(client)
        client.post("/admin/login", data={"username": "admin", "password": ADMIN_PW, "pre": pre,
                                          "cf-turnstile-response": "ok"})
    assert db.query(AdminSession).count() == 1


def test_note_requires_visibility(client, db):
    sysinfo(client)
    client.post("/api/audit/conn", json={**DEV, "conn_id": 5, "action": "new", "nonce": "n1"})
    client.post("/api/audit/conn", json={**DEV, "conn_id": 5, "peer": ["9", "x"], "session_id": 77, "nonce": "n2"})
    tok = token_for(client, db, "estraneo")   # not the owner, no group
    d = db.query(Device).one()
    d.user_id = None
    db.commit()
    assert client.get("/api/audit/conn/active", params={"id": DEV["id"], "session_id": "77"},
                      headers=auth(tok)).json() == ""
    client.put("/api/audit", json={"guid": str(db.query(AuditConn).one().id), "note": "hack"}, headers=auth(tok))
    db.expire_all()
    assert db.query(AuditConn).one().note == ""


def test_password_reset_kills_admin_sessions(client, db):
    make_user(db)
    other = make_user(db, username="altro")
    admin_login(client, db)
    db.add(AdminSession(token_hash="x" * 64, user_id=other.id, stage="full", csrf_token="c"))
    db.commit()
    csrf = get_csrf(client.get(f"/admin/users/{other.id}").text)
    client.post(f"/admin/users/{other.id}/password", data={"password": "a brand new password 9", "csrf": csrf})
    assert db.query(AdminSession).filter_by(user_id=other.id).count() == 0


def test_origin_must_match_exactly(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/groups").text)
    r = client.post("/admin/groups/new", data={"name": "x", "csrf": csrf}, headers={"Origin": "http://localhost"})
    assert r.status_code == 403
