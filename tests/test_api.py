import json

import pyotp

from app import client_config
from app.models import AuditConn, ClientToken, Device, Group, User
from conftest import DEV, USER_PW, admin_login, get_csrf, make_user


def login(client, username="mario", pw=USER_PW, **extra):
    body = {"username": username, "password": pw, "id": DEV["id"], "uuid": DEV["uuid"], "autoLogin": True,
            "type": "account", "deviceInfo": {"os": "windows", "type": "client", "name": "PC-1"}, **extra}
    return client.post("/api/login", json=body)


def token_for(client, db, username="mario", **kw):
    make_user(db, username=username, pw=USER_PW, admin=False, totp=False, **kw)
    r = login(client, username)
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def auth(tok):
    return {"Authorization": f"Bearer {tok}"}


def sysinfo(client, **over):
    body = {"cpu": "i7", "memory": "16GB", "os": "windows / Windows 11 Pro", "hostname": "PC-1",
            "username": "bob", "version": "1.5.4", **DEV, **over}
    return client.post("/api/sysinfo", json=body)


def test_login_options(client):
    assert client.get("/api/login-options").json() == []


def test_login_and_current_user(client, db):
    tok = token_for(client, db)
    r = client.post("/api/currentUser", json=DEV, headers=auth(tok))
    assert r.status_code == 200 and r.json()["name"] == "mario" and r.json()["is_admin"] is False
    assert client.post("/api/currentUser", json=DEV, headers=auth("bogus")).status_code == 401


def test_login_wrong_password(client, db):
    make_user(db, username="mario", pw=USER_PW, admin=False, totp=False)
    r = login(client, pw="nope")
    assert r.status_code == 400 and "error" in r.json()


def test_login_with_totp(client, db):
    u = make_user(db, username="mario", pw=USER_PW, admin=False, totp=True)
    r = login(client).json()
    assert r["type"] == "email_check" and r["tfa_type"] == "tfa_check" and r["user"]["name"] == "mario"
    step2 = {"verificationCode": "000000", "tfaCode": "000000", "secret": r["secret"], "username": "mario",
             "id": DEV["id"], "uuid": DEV["uuid"], "autoLogin": True, "type": "email_code",
             "deviceInfo": {"os": "windows", "type": "client", "name": "PC-1"}}
    assert "error" in client.post("/api/login", json=step2).json()
    code = pyotp.TOTP(u.totp_secret).now()
    r2 = client.post("/api/login", json={**step2, "verificationCode": code, "tfaCode": code}).json()
    assert r2["type"] == "access_token" and r2["access_token"]
    # the secret cannot be reused
    assert "error" in client.post("/api/login", json={**step2, "verificationCode": code, "tfaCode": code}).json()


def test_logout_revokes(client, db):
    tok = token_for(client, db)
    r = client.post("/api/logout", json=DEV, headers=auth(tok))
    assert r.status_code == 200 and r.content == b""
    assert client.post("/api/currentUser", json=DEV, headers=auth(tok)).status_code == 401


def test_disabled_user_token_rejected(client, db):
    tok = token_for(client, db)
    u = db.query(User).filter_by(username="mario").one()
    u.active = False
    db.commit()
    assert client.post("/api/currentUser", json=DEV, headers=auth(tok)).status_code == 401


def test_heartbeat_and_sysinfo(client, db):
    assert client.post("/api/heartbeat", json={**DEV, "ver": 1005040}).json() == {"sysinfo": 1}
    r = sysinfo(client)
    assert r.text == "SYSINFO_UPDATED" and r.headers["content-type"].startswith("text/plain")
    assert client.post("/api/heartbeat", json={**DEV, "ver": 1005040, "conns": [3]}).json() == {}
    dev = db.query(Device).one()
    assert dev.hostname == "PC-1" and dev.conns == 1 and dev.version == "1.5.4"


def test_uuid_mismatch_ignored(client, db):
    sysinfo(client)
    sysinfo(client, uuid="other", hostname="EVIL")
    db.expire_all()
    assert db.query(Device).one().hostname == "PC-1"


def test_disconnect_via_heartbeat(client, db):
    sysinfo(client)
    client.post("/api/heartbeat", json={**DEV, "conns": [3, 7]})
    make_user(db)
    admin_login(client, db)
    dev = db.query(Device).one()
    page = client.get(f"/admin/devices/{dev.id}").text
    assert "Close connections" in page
    client.post(f"/admin/devices/{dev.id}/disconnect", data={"csrf": get_csrf(page)})
    assert client.post("/api/heartbeat", json={**DEV, "conns": [3, 7]}).json() == {"disconnect": [3, 7]}
    assert client.post("/api/heartbeat", json={**DEV, "conns": [3, 7]}).json() == {}


def test_audit_conn_lifecycle(client, db):
    sysinfo(client)
    base = {**DEV, "conn_id": 5, "session_id": 0}
    for rec in (
        {**base, "ip": "1.2.3.4", "action": "new", "nonce": "n1"},
        {**base, "peer": ["987654321", "Tecnico"], "type": 0, "primary_auth": 3, "two_factor": 1,
         "session_id": 42, "nonce": "n2"},
        {**base, "peer": ["987654321", "Tecnico"], "type": 0, "session_id": 42, "nonce": "n2"},  # duplicate
        {**base, "action": "close", "session_id": 42, "nonce": "n3"},
    ):
        r = client.post("/api/audit/conn", json=rec)
        assert r.status_code == 200 and r.content == b""
    row = db.query(AuditConn).one()
    assert (row.peer_id, row.action, row.ip, row.session_id) == ("987654321", "closed", "1.2.3.4", "42")
    assert "permanent password" in row.auth and "TOTP" in row.auth


def test_audit_from_unknown_device_dropped(client, db):
    r = client.post("/api/audit/conn", json={"id": "999", "uuid": "x", "action": "new", "conn_id": 1})
    assert r.status_code == 200 and r.content == b""
    assert db.query(AuditConn).count() == 0


def test_audit_file_and_alarm(client, db):
    sysinfo(client)
    info = json.dumps({"ip": "1.2.3.4", "name": "T", "num": 1, "files": [["a.txt", 3]]})
    assert client.post("/api/audit/file", json={**DEV, "peer_id": "9", "conn_id": 1, "type": 1, "path": "C:\\x",
                                                "is_file": True, "info": info, "nonce": "f1"}).content == b""
    assert client.post("/api/audit/alarm", json={**DEV, "typ": 2, "info": "{}", "conn_id": 1,
                                                 "nonce": "a1"}).content == b""


def test_note_flow(client, db):
    sysinfo(client)
    client.post("/api/audit/conn", json={**DEV, "conn_id": 5, "action": "new", "nonce": "n1"})
    client.post("/api/audit/conn", json={**DEV, "conn_id": 5, "peer": ["9", "x"], "session_id": 77, "nonce": "n2"})
    tok = token_for(client, db)
    guid = client.get("/api/audit/conn/active", params={"id": DEV["id"], "session_id": "77", "conn_type": 0},
                      headers=auth(tok)).json()
    assert guid
    assert client.put("/api/audit", json={"guid": guid, "note": "assistenza stampante"}, headers=auth(tok)).status_code == 200
    db.expire_all()
    assert db.query(AuditConn).one().note == "assistenza stampante"


def test_address_book_legacy_endpoints(client, db):
    # old clients still use /api/ab: it works on the personal address book
    tok = token_for(client, db)
    assert json.loads(client.get("/api/ab", headers=auth(tok)).json()["data"])["peers"] == []
    data = json.dumps({"tags": ["casa"], "peers": [{"id": "1", "alias": "Nonna", "tags": ["casa"]}],
                       "tag_colors": json.dumps({"casa": 4278190335})})
    assert client.post("/api/ab", json={"data": data}, headers=auth(tok)).status_code == 200
    doc = json.loads(client.get("/api/ab", headers=auth(tok)).json()["data"])
    assert doc["tags"] == ["casa"] and doc["peers"][0]["alias"] == "Nonna" and doc["peers"][0]["tags"] == ["casa"]
    assert json.loads(doc["tag_colors"]) == {"casa": 4278190335}
    assert client.post("/api/ab", json={"data": "not json"}, headers=auth(tok)).status_code == 400
    assert client.get("/api/ab").status_code == 401


def test_group_visibility(client, db):
    g = Group(name="Famiglia", share_member_devices=True)
    db.add(g)
    db.commit()
    tok_a = token_for(client, db, "anna", group_id=g.id)
    make_user(db, username="bruno", pw=USER_PW, admin=False, totp=False, group_id=g.id)
    make_user(db, username="carlo", pw=USER_PW, admin=False, totp=False)
    for rd, owner in (("111", "bruno"), ("222", "carlo")):
        sysinfo(client, id=rd, uuid=rd)
        d = db.query(Device).filter_by(rd_id=rd).one()
        d.user_id = db.query(User).filter_by(username=owner).one().id
    db.commit()
    peers = client.get("/api/peers", params={"current": 1, "pageSize": 100, "accessible": "", "status": 1},
                       headers=auth(tok_a)).json()
    assert peers["total"] == 1 and peers["data"][0]["id"] == "111"
    assert peers["data"][0]["device_group_name"] == "Famiglia"
    users = client.get("/api/users", params={"current": 1, "pageSize": 100}, headers=auth(tok_a)).json()
    assert sorted(u["name"] for u in users["data"]) == ["anna", "bruno"]
    groups = client.get("/api/device-group/accessible", headers=auth(tok_a)).json()
    assert groups == {"total": 1, "data": [{"name": "Famiglia"}]}


def test_login_binds_device_to_user(client, db):
    sysinfo(client)
    token_for(client, db)
    db.expire_all()
    assert db.query(Device).one().user.username == "mario"
    assert db.query(ClientToken).count() == 1


def test_config_string_roundtrip():
    s = client_config.encode({"host": "h", "relay": "r", "api": "https://a", "key": "K="})
    assert client_config.decode(s) == {"host": "h", "relay": "r", "api": "https://a", "key": "K="}
    assert "-EncodedCommand" in client_config.windows_script()


def test_admin_pages_smoke(client, db):
    make_user(db)
    sysinfo(client)
    client.post("/api/audit/conn", json={**DEV, "conn_id": 5, "action": "new", "nonce": "n1"})
    admin_login(client, db)
    dev = db.query(Device).one()
    for path in ("/admin/", "/admin/devices", f"/admin/devices/{dev.id}", "/admin/users", "/admin/users/new",
                 "/admin/users/1", "/admin/groups", "/admin/tokens", "/admin/audit/conn", "/admin/audit/file",
                 "/admin/audit/alarm", "/admin/log", "/admin/client", "/admin/account"):
        r = client.get(path)
        assert r.status_code == 200, (path, r.text[:500])
    r = client.get("/admin/client/install-rustdesk.zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"


def test_admin_user_crud(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/users/new").text)
    r = client.post("/admin/users/new", data={"username": "mario", "password": "short", "csrf": csrf})
    assert r.status_code == 400
    r = client.post("/admin/users/new", data={"username": "mario", "password": USER_PW, "csrf": csrf,
                                              "email": "not-an-email"})
    assert r.status_code == 400
    r = client.post("/admin/users/new", data={"username": "mario", "password": USER_PW, "csrf": csrf,
                                              "email": "Mario@Example.com"}, follow_redirects=False)
    assert r.status_code == 303
    # email not confirmed yet: the client cannot sign in
    r = login(client)
    assert "error" in r.json() and "confirm" in r.json()["error"]
    from app.db import utcnow
    u = db.query(User).filter_by(username="mario").one()
    assert u.email == "mario@example.com"
    u.email_verified_at = utcnow()
    db.commit()
    assert "access_token" in login(client).json()


def _anon():
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app, headers={"Origin": "http://testserver", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})


def _try_dl(anon, code, captcha="ok"):
    import re
    pre = re.search(r'name="pre" value="([^"]+)"', anon.get("/download").text).group(1)
    return anon.post("/download", data={"code": code, "pre": pre, "cf-turnstile-response": captcha})


def test_public_download_with_otp(client, db):
    import io
    import re
    import zipfile
    anon = _anon()
    assert "isn&#39;t available" in anon.get("/download").text      # off by default
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/client").text)
    client.post("/admin/client/download", data={"enable": "1", "csrf": csrf})
    code = re.search(r'<b class="otp">(\d{6})</b>', client.get("/admin/client").text).group(1)

    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    assert _try_dl(anon, wrong).status_code == 400
    assert _try_dl(anon, code, captcha="bad").status_code == 400
    page = _try_dl(anon, code)    # the page auto-starts the Windows zip (official mode)
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    r = anon.get(re.search(r'data-auto="([^"]+)"', page.text).group(1))
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert sorted(zipfile.ZipFile(io.BytesIO(r.content)).namelist()) == ["README.txt", "install-rustdesk.cmd"]
    assert r.headers.get("content-security-policy")
    # single use: the same code no longer works, the panel shows a new one
    assert _try_dl(anon, code).status_code == 400
    new = re.search(r'<b class="otp">(\d{6})</b>', client.get("/admin/client").text).group(1)
    assert new != code and _try_dl(anon, new).status_code == 200

    client.post("/admin/client/download", data={"csrf": csrf})
    assert "isn&#39;t available" in anon.get("/download").text
    assert anon.get("/d/qualcosa").status_code == 404


def test_otp_rotates_with_time(db):
    from app import client_config
    client_config.set_download_enabled(db, True)
    t = 1_000_000 * client_config.OTP_PERIOD
    c0, left = client_config.current_otp(db, now=t)
    assert left == client_config.OTP_PERIOD
    c1, _ = client_config.current_otp(db, now=t + client_config.OTP_PERIOD)
    assert c0 != c1
    # still valid in the next period, not beyond
    assert client_config.check_and_consume_otp(db, c0, now=t + client_config.OTP_PERIOD + 5)
    c0b, _ = client_config.current_otp(db, now=t)
    assert not client_config.check_and_consume_otp(db, c0b, now=t + 2 * client_config.OTP_PERIOD + 5)


def test_download_bruteforce_blocked(client, db):
    from app import client_config
    client_config.set_download_enabled(db, True)
    db.commit()
    anon = _anon()
    anon.headers["X-Real-IP"] = "198.51.100.98"
    for _ in range(10):
        assert _try_dl(anon, "000000").status_code == 400
    assert anon.get("/download").status_code == 403   # banned: even the right code can't be tried now
    assert anon.post("/download", data={"code": client_config.current_otp(db)[0]}).status_code == 403


def test_client_api_groups_and_peers(client, db):
    from app.models import GroupInclude, UserGroup
    tecnici, a = Group(name="Tecnici 1", sees_unassigned=True), Group(name="Cliente A")
    db.add_all([tecnici, a])
    db.commit()
    db.add(GroupInclude(group_id=a.id, included_group_id=tecnici.id))
    db.commit()
    tok = token_for(client, db, "red", group_id=tecnici.id)
    red = db.query(User).filter_by(username="red").one()
    cli = make_user(db, username="cli", pw=USER_PW, admin=False, totp=False, group_id=a.id)
    db.add_all([Device(rd_id="1", hostname="g", group_id=a.id), Device(rd_id="2", hostname="p", user_id=red.id),
                Device(rd_id="3", hostname="o")])
    db.commit()
    groups = client.get("/api/device-group/accessible", headers=auth(tok)).json()
    assert [g["name"] for g in groups["data"]] == ["Cliente A", "Tecnici 1", "Not assigned"]
    peers = client.get("/api/peers", headers=auth(tok)).json()["data"]
    by_id = {p["id"]: p["device_group_name"] for p in peers}
    assert by_id["1"] == "Cliente A" and by_id["2"] == "Tecnici 1" and by_id["3"] == "Not assigned"
    users = client.get("/api/users", headers=auth(tok)).json()["data"]
    assert sorted(u["name"] for u in users) == ["cli", "red"]   # direct members of red's effective groups
