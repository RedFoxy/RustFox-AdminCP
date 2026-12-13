"""Every value sent to the server is checked: a bad one gets a 400 with a message, nothing is saved, and
nothing ever ends in a 500. The client API keeps the answers the RustDesk clients expect."""
import json
import re

import pyotp
import pytest
from starlette.routing import Route

from app import client_config, notify_rules, notify_send, settings_store
from app.main import app
from app.models import (
    AbBook, AbPeer, AbRule, AbTag, AdminLog, AuditConn, ClientToken, Device, Group, IpBan, IpListEntry,
    NotifyOutbox, User,
)
from conftest import DEV, USER_PW, admin_login, get_csrf, get_pre, make_user, post_login

GARBAGE = ["²", "\x00", "x" * 10_000, "-1", "99999999999999999999"]


def admin(client, db):
    make_user(db, "boss")
    admin_login(client, db, "boss")
    return get_csrf(client.get("/admin/").text)


def bad(r):
    """A refusal with a message on a page (not FastAPI's JSON)."""
    assert r.status_code == 400, (r.status_code, r.text[:300])
    assert "text/html" in r.headers["content-type"]
    return r.text


def logged(db, action):
    return db.query(AdminLog).filter_by(action=action).count()


# ---------------------------------------------------------------- the known bug

@pytest.mark.parametrize("value", ["²", "١٥", "15\n", "\x00", "45", "", "-1", "99999999999999999999", "x" * 10_000])
def test_email_interval_only_plain_numbers_from_the_list(client, db, value):
    csrf = admin(client, db)
    page = bad(client.post("/admin/notifications/email", data={"csrf": csrf, "interval": value}))
    assert "Pick one of the intervals" in page or "too long" in page or "characters" in page
    db.expire_all()
    assert settings_store.get_value(db, notify_send.EMAIL_INTERVAL) == ""
    assert logged(db, "notify_email") == 0
    r = client.post("/admin/notifications/email", data={"csrf": csrf, "interval": "360"}, follow_redirects=False)
    assert r.status_code == 303


def test_interval_field_is_limited_in_the_browser_too(client, db):
    admin(client, db)
    page = client.get("/admin/notifications").text
    assert re.search(r'<select name="interval" required>', page)


# ---------------------------------------------------------------- panel forms

def test_bad_path_ids_are_400_not_500(client, db):
    admin(client, db)
    for url in ("/admin/devices/99999999999999999999", "/admin/users/%C2%B2", "/admin/groups/1_0",
                "/admin/ab/%D9%A1", "/admin/users/1234567890"):
        assert "address isn" in bad(client.get(url)), url


def test_page_number_garbage_is_page_one(client, db):
    admin(client, db)
    for p in ("99999999999999999999", "²", "١", "-1"):
        assert client.get(f"/admin/log?p={p}").status_code == 200
        assert client.get(f"/admin/audit/conn?p={p}").status_code == 200


def test_search_too_long_or_with_control_characters(client, db):
    admin(client, db)
    assert "too long" in bad(client.get("/admin/devices", params={"q": "x" * 101}))
    assert "characters that aren" in bad(client.get("/admin/devices", params={"q": "a\x00b"}))
    assert client.get("/admin/devices", params={"q": "PC-1"}).status_code == 200


def test_device_text_with_control_characters_not_saved(client, db):
    csrf = admin(client, db)
    d = Device(rd_id="123456789", alias="old")
    db.add(d)
    db.commit()
    for alias in ("a\x00b", "a\nb", "x" * 129):
        bad(client.post(f"/admin/devices/{d.id}", data={"csrf": csrf, "alias": alias, "note": ""}))
    db.expire_all()
    assert db.get(Device, d.id).alias == "old" and logged(db, "device_edit") == 0


def test_user_form_refuses_bad_values(client, db):
    csrf = admin(client, db)
    base = {"csrf": csrf, "username": "mario", "password": USER_PW, "email": "mario@example.com"}
    bad(client.post("/admin/users/new", data={**base, "display_name": "Mario\nRossi"}))
    bad(client.post("/admin/users/new", data={**base, "language": "xx"}))
    bad(client.post("/admin/users/new", data={**base, "groups": ["²"]}))
    bad(client.post("/admin/users/new", data={**base, "primary_group_id": "١"}))
    bad(client.post("/admin/users/new", data={**base, "email": "mario@example.com\x00"}))
    db.expire_all()
    assert db.query(User).filter_by(username="mario").count() == 0


def test_language_must_be_one_of_the_list(client, db):
    csrf = admin(client, db)
    bad(client.post("/admin/account/language", data={"csrf": csrf, "language": "xx"}))
    db.expire_all()
    assert db.query(User).filter_by(username="boss").one().language == ""


def test_group_name_too_long_or_on_two_lines(client, db):
    csrf = admin(client, db)
    assert "at most 64" in bad(client.post("/admin/groups/new", data={"csrf": csrf, "name": "g" * 65}))
    bad(client.post("/admin/groups/new", data={"csrf": csrf, "name": "a\nb"}))
    bad(client.post("/admin/groups/new", data={"csrf": csrf}))   # name missing
    db.expire_all()
    assert db.query(Group).count() == 0


def test_group_member_ids_must_be_plain(client, db):
    csrf = admin(client, db)
    g = Group(name="Clienti")
    db.add(g)
    db.commit()
    for v in ("²", "١", "99999999999999999999", "1\n"):
        bad(client.post(f"/admin/groups/{g.id}/members", data={"csrf": csrf, "users": [v]}))
    assert logged(db, "group_members") == 0


def _book(db):
    b = AbBook(guid="g-1", name="Clienti", personal=False, owner_id=db.query(User).first().id)
    db.add(b)
    db.commit()
    return b


def test_address_book_forms(client, db):
    csrf = admin(client, db)
    b = _book(db)
    db.add(AbPeer(book_id=b.id, rd_id="111111111", alias="old"))
    db.add(Device(rd_id="222222222"))
    db.commit()
    p = db.query(AbPeer).one()
    bad(client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={"csrf": csrf, "rdp_port": "²"}))
    bad(client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={"csrf": csrf, "rdp_port": "70000"}))
    bad(client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={"csrf": csrf, "platform": "BeOS"}))
    bad(client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={"csrf": csrf, "alias": "a\x00"}))
    bad(client.post(f"/admin/ab/{b.id}/peers/add", data={"csrf": csrf, "rd_id": "333333333\n"}))
    bad(client.post(f"/admin/ab/{b.id}/peers/add-devices", data={"csrf": csrf, "device": ["²"]}))
    bad(client.post(f"/admin/ab/{b.id}/peers/add-devices", data={"csrf": csrf, "device": ["99999999999999999999"]}))
    bad(client.post(f"/admin/ab/{b.id}/tags/add", data={"csrf": csrf, "name": "\x00"}))
    bad(client.post(f"/admin/ab/{b.id}/tags/add", data={"csrf": csrf, "name": "ok", "color": "red"}))
    bad(client.post(f"/admin/ab/{b.id}/rules/add", data={"csrf": csrf, "target": "u:²", "rule": "1"}))
    bad(client.post(f"/admin/ab/{b.id}/rules/add", data={"csrf": csrf, "target": "u:99999999999999999999"}))
    bad(client.post(f"/admin/ab/{b.id}/rules/add", data={"csrf": csrf, "target": "u:1", "rule": "9"}))
    db.expire_all()
    assert db.query(AbPeer).count() == 1 and db.get(AbPeer, p.id).alias == "old" and not db.get(AbPeer, p.id).rdp_port
    assert db.query(AbTag).count() == 0 and db.query(AbRule).count() == 0


def test_notification_forms(client, db):
    csrf = admin(client, db)
    g = Group(name="Clienti")
    db.add(g)
    db.commit()
    for chat in ("123\n", "-١٢٣", "²", "\x00"):
        bad(client.post("/admin/notifications/telegram", data={"csrf": csrf, "chat": chat}))
        bad(client.post(f"/admin/groups/{g.id}/notifications", data={"csrf": csrf, "telegram_chat": chat,
                                                                     "notify_server": "off", "notify_device": "off"}))
    bad(client.post(f"/admin/groups/{g.id}/notifications", data={"csrf": csrf, "notify_server": "sometimes"}))
    bad(client.post("/admin/notifications/test", data={"csrf": csrf, "chat": "²"}))
    for data in ({"subject": "a\nb", "body": "x"}, {"subject": "s", "body": "x\x00"},
                 {"subject": "s", "body": "x", "channel": "fax"}, {"subject": "s", "body": "x", "target": ["²"]}):
        bad(client.post("/admin/notifications/broadcast", data={"csrf": csrf, "channel": "both", "target": ["all"],
                                                                 **data}))
    db.expire_all()
    assert settings_store.get_value(db, notify_rules.TELEGRAM_CHAT) == ""
    assert db.get(Group, g.id).telegram_chat in ("", None) and db.query(NotifyOutbox).count() == 0


def test_broadcast_counts_a_line_break_as_one_character(client, db, mail_on):
    """The browser's maxlength counts a line break once but sends \\r\\n: exactly 3000 must pass."""
    csrf = admin(client, db)
    body = ("x" * 99 + "\r\n") * 29 + "x" * 100   # 30 lines: 3000 characters, the line breaks counted once
    assert len(body.replace("\r\n", "\n")) == 3000 and len(body) == 3029
    form = {"csrf": csrf, "subject": "Avviso", "channel": "email", "target": ["all"]}
    r = client.post("/admin/notifications/broadcast", data={**form, "body": body}, follow_redirects=False)
    assert r.status_code == 303
    assert "at most 3000" in bad(client.post("/admin/notifications/broadcast", data={**form, "body": body + "z"}))
    assert db.query(NotifyOutbox).count() == 1


def test_peer_with_a_platform_from_the_client_can_still_be_saved(client, db):
    csrf = admin(client, db)
    b = _book(db)
    p = AbPeer(book_id=b.id, rd_id="111111111", platform="iOS", hostname="pc\x00uno", username="bob\x1b",
               note="riga 1\nriga 2", rdp_port="abc")
    db.add(p)
    db.commit()
    page = client.get(f"/admin/ab/{b.id}/peers/{p.id}").text
    assert 'value="pcuno"' in page and 'value="bob"' in page and ">\nriga 1\nriga 2</textarea>" in page
    assert 'value="iOS" selected' in page and 'name="rdp_port" value=""' in page
    # what the browser sends back for that page, with only the alias changed
    r = client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={
        "csrf": csrf, "alias": "Nuovo", "platform": "iOS", "hostname": "pcuno", "username": "bob",
        "note": "riga 1\r\nriga 2", "rdp_port": "", "rdp_username": ""}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    p = db.get(AbPeer, p.id)
    assert p.alias == "Nuovo" and p.platform == "iOS" and p.note == "riga 1\nriga 2"
    bad(client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={"csrf": csrf, "platform": "BeOS"}))


def test_peer_with_a_long_platform_and_a_leading_new_line_can_still_be_saved(client, db):
    """A client may store a platform longer than the form allows and a note that starts with a new line:
    saving the page unchanged must keep working."""
    csrf = admin(client, db)
    b = _book(db)
    p = AbPeer(book_id=b.id, rd_id="222222222", platform="P" * 80, note="\nprima riga")
    db.add(p)
    db.commit()
    page = client.get(f"/admin/ab/{b.id}/peers/{p.id}").text
    assert f'value="{"P" * 64}" selected' in page
    assert ">\n\nprima riga</textarea>" in page   # the browser drops the first new line, the note keeps its own
    r = client.post(f"/admin/ab/{b.id}/peers/{p.id}", data={
        "csrf": csrf, "alias": "", "platform": "P" * 64, "note": "\r\nprima riga"}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.get(AbPeer, p.id).note == "prima riga"   # the server trims the note, as for every other value


def test_broadcast_body_keeps_its_lines(client, db, mail_on):
    csrf = admin(client, db)
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "Manutenzione", "body": "Riga uno\r\nRiga due", "channel": "email",
        "target": ["all"]}, follow_redirects=False)
    assert r.status_code == 303
    assert '"Riga uno\\nRiga due"' in db.query(NotifyOutbox).first().payload


def test_protection_forms(client, db):
    csrf = admin(client, db)
    for minutes in ("²", "١٠", "-1", "99999999999999999999"):
        bad(client.post("/admin/blocked-ips/ban", data={"csrf": csrf, "network": "203.0.113.7", "minutes": minutes}))
    bad(client.post("/admin/blocked-ips/ban", data={"csrf": csrf, "network": "203.0.113.7\n", "minutes": "60"}))
    for v in ("²", "١", "99999999999999999999"):
        bad(client.post("/admin/blocked-ips/unban", data={"csrf": csrf, "ban_id": v}))
        bad(client.post("/admin/blocked-ips/entry/delete", data={"csrf": csrf, "entry_id": v}))
    bad(client.post("/admin/blocked-ips/deny", data={"csrf": csrf, "network": "203.0.113.7", "note": "a\nb"}))
    from app.admin_protect import BAN_FIELDS
    from app.config import get_settings
    current = {f.name: str(getattr(get_settings(), f.name)) for f in BAN_FIELDS}
    bad(client.post("/admin/protection", data={"csrf": csrf, **current, "ip_max_fail": "١٠"}))
    db.expire_all()
    assert db.query(IpBan).count() == 0 and db.query(IpListEntry).count() == 0
    assert settings_store.get_value(db, settings_store.PREFIX + "ip_max_fail") == ""


@pytest.mark.parametrize("value", ["١٢٠", "²", "1_20", "+120", "99999999999999999999"])
def test_settings_numbers_are_plain(client, db, value):
    csrf = admin(client, db)
    page = bad(client.post("/admin/settings", data={"csrf": csrf, "online_seconds": value}))
    assert "must be a number" in page or "between" in page
    db.expire_all()
    assert settings_store.get_value(db, settings_store.PREFIX + "online_seconds") == ""


def test_client_page_inputs(client, db):
    csrf = admin(client, db)
    bad(client.post("/admin/client/delivery", data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "x" * 300}))
    r = client.put("/admin/client/upload", params={"kind": "official", "version": "١.٥.٥", "platform": "windows",
                                                   "arch": "x86_64", "format": "exe", "name": "a.exe"},
                   content=b"MZ" + b"x" * 10, headers={"x-csrf-token": csrf})
    assert r.status_code == 400 and "error" in r.json()


# ---------------------------------------------------------------- codes: "²" passes str.isdigit()

def test_totp_code_with_odd_digits_is_just_wrong(client, db):
    make_user(db)
    post_login(client)
    csrf = get_csrf(client.get("/admin/2fa").text)
    assert client.post("/admin/2fa", data={"code": "²²²²²²", "csrf": csrf}).status_code == 400
    assert client.post("/admin/2fa", data={"code": "١٢٣٤٥٦", "csrf": csrf}).status_code == 400


def test_account_password_code_with_odd_digits(client, db):
    csrf = admin(client, db)
    r = client.post("/admin/account/password", data={"csrf": csrf, "current": "x", "password": USER_PW,
                                                     "code": "²²²²²²"})
    assert r.status_code == 400


def test_download_code_with_odd_digits(client, db):
    client_config.set_download_enabled(db, True)
    db.commit()
    pre = get_pre(client, "/download")
    r = client.post("/download", data={"code": "²²²²²²", "pre": pre, "cf-turnstile-response": "ok"})
    assert r.status_code == 400


# ---------------------------------------------------------------- client API: same answers as before, never a 500

def test_api_login_odd_tfa_code(client, db):
    u = make_user(db, "mario", pw=USER_PW, admin=False, totp=True)
    first = client.post("/api/login", json={"username": "mario", "password": USER_PW, **DEV}).json()
    r = client.post("/api/login", json={"type": "email_code", "secret": first["secret"], "username": "mario",
                                        "tfaCode": "²²²²²²", **DEV})
    assert r.status_code == 400 and "error" in r.json()
    assert u.id


def test_api_deeply_nested_json_is_a_malformed_request(client, db, monkeypatch):
    from app import api
    reported = []
    monkeypatch.setattr(api, "report_bad_request", lambda request, db, reason, kind="bad_request": reported.append(reason))
    deep = "[" * 100_000 + "]" * 100_000
    r = client.post("/api/login", content=deep, headers={"content-type": "application/json"})
    assert r.status_code == 400 and "error" in r.json()
    assert reported == ["body"]   # fed to the protection like any other malformed request
    assert client.post("/api/heartbeat", content=deep).json() == {}
    assert client.post("/api/sysinfo", content=deep).text == "ID_NOT_FOUND"


def _sysinfo(client, **over):
    return client.post("/api/sysinfo", json={"hostname": "PC-1", "os": "windows", **DEV, **over})


def test_api_ids_with_a_trailing_newline_are_unknown(client, db):
    assert client.post("/api/sysinfo", json={**DEV, "id": "123456789\n"}).text == "ID_NOT_FOUND"
    assert client.post("/api/heartbeat", json={**DEV, "id": "123456789\n"}).json() == {}
    assert db.query(Device).count() == 0


def test_api_texts_lose_control_characters(client, db):
    assert _sysinfo(client, hostname="PC\x00-1\n", username="bob\x1b[31m").text == "SYSINFO_UPDATED"
    d = db.query(Device).one()
    assert d.hostname == "PC-1" and d.os_username == "bob[31m"


def _post(client, url, body):
    return client.post(url, content=json.dumps(body), headers={"content-type": "application/json"})   # Infinity too


@pytest.mark.parametrize("number", [1e300, 10**30, -(10**30), float("inf"), "99999999999999999999", "²", "١"])
def test_api_numbers_out_of_range_never_crash(client, db, number):
    _sysinfo(client)
    body = {**DEV, "action": "new", "conn_id": number, "type": number, "session_id": "s1"}
    assert _post(client, "/api/audit/conn", body).status_code == 200
    assert _post(client, "/api/audit/conn", {**body, "action": "", "peer": ["1", "x"], "primary_auth": number,
                                                "two_factor": number}).status_code == 200
    assert _post(client, "/api/audit/file", {**DEV, "type": number, "path": "/x"}).status_code == 200
    assert _post(client, "/api/audit/alarm", {**DEV, "typ": number, "info": "x"}).status_code == 200
    assert _post(client, "/api/heartbeat", {**DEV, "conns": [number, 1], "ver": number}).status_code == 200
    for row in db.query(AuditConn):
        assert abs(row.conn_id) < 2**63 and abs(row.conn_type or 0) < 2**63


def test_api_audit_note_huge_guid(client, db):
    make_user(db, "mario", pw=USER_PW, admin=False, totp=False)
    tok = client.post("/api/login", json={"username": "mario", "password": USER_PW, **DEV}).json()["access_token"]
    for guid in (99999999999999999999, "²", 1e300):
        r = client.put("/api/audit", json={"guid": guid, "note": "x"}, headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 200
    r = client.get("/api/peers", params={"current": "99999999999999999999", "pageSize": "²"},
                   headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200 and r.json()["data"] == []


def test_api_address_book_keeps_its_error_format(client, db):
    make_user(db, "mario", pw=USER_PW, admin=False, totp=False)
    tok = client.post("/api/login", json={"username": "mario", "password": USER_PW, **DEV}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    guid = client.post("/api/ab/personal", headers=h).json()["guid"]
    r = client.post(f"/api/ab/peer/add/{guid}", json={"id": "123456789\n"}, headers=h)
    assert r.status_code == 400 and "error" in r.json()
    r = client.post(f"/api/ab/peer/add/{guid}", json={"id": "123456789", "alias": "PC\x00 uno", "note": "a\nb\x00"},
                    headers=h)
    assert r.status_code == 200 and r.content == b""
    p = db.query(AbPeer).one()
    assert p.alias == "PC uno" and p.note == "a\nb"


# ---------------------------------------------------------------- the sweep: garbage everywhere, never a 500

SKIP = {"/admin/logout", "/admin/client/official/fetch"}   # signs out; reaches GitHub


def _routers():
    from app import admin_ab, admin_auth, admin_clients, admin_notify, admin_pages, admin_protect, admin_settings
    return [m.router for m in (admin_auth, admin_pages, admin_ab, admin_clients, admin_settings, admin_notify,
                               admin_protect)]


def _admin_routes():
    out = []
    for r in (r for router in _routers() for r in router.routes):
        if isinstance(r, Route) and r.path.startswith("/admin") and r.path not in SKIP:
            for m in sorted((r.methods or set()) & {"POST", "PUT"}):
                out.append((m, r.path))
    return out


def _field_names():
    names = {"interval", "target", "notify_server", "notify_device", "telegram_chat", "device", "tags", "reset",
             "chat", "channel", "rule", "users", "included", "groups"}
    names |= {f.name for f in settings_store.FIELDS}
    for r in (r for router in _routers() for r in router.routes):
        dep = getattr(r, "dependant", None)
        for p in (dep.body_params if dep else []):
            names.add(p.alias)
    names.discard("csrf")
    names.discard("token")   # the Gmail token is a file upload; a text value there is a 400 already
    return names


@pytest.mark.parametrize("value", GARBAGE)
def test_garbage_to_every_admin_form_never_500(db, value):
    from fastapi.testclient import TestClient
    with TestClient(app, headers={"Origin": "http://testserver"}, raise_server_exceptions=False) as client:
        make_user(db, "boss")
        victim = make_user(db, "victim", admin=False, totp=False)
        admin_login(client, db, "boss")
        csrf = get_csrf(client.get("/admin/").text)
        g = Group(name="Clienti")
        d = Device(rd_id="123456789")
        db.add_all([g, d])
        db.commit()
        b = _book(db)
        t = AbTag(book_id=b.id, name="tag")
        p = AbPeer(book_id=b.id, rd_id="111111111")
        rule = AbRule(book_id=b.id, user_id=victim.id, rule=1)
        tok = ClientToken(token_hash="h", user_id=victim.id, rd_id="1", uuid="u", device_name="d", ip="1.1.1.1")
        from app.db import utcnow
        tok.created_at = tok.last_used_at = tok.expires_at = utcnow()
        db.add_all([t, p, rule, tok])
        db.commit()
        ids = {"dev_id": d.id, "uid": victim.id, "gid": g.id, "bid": b.id, "pid": p.id, "tid": t.id, "rid": rule.id,
               "pk": 1}
        data = {n: value for n in _field_names()}
        failures = []
        for method, path in _admin_routes():
            url = path
            for key, val in ids.items():
                url = url.replace("{" + key + "}", str(val))
            bad_url = re.sub(r"/\d+(?=/|$)", "/" + value[:30].replace("\x00", "%00"), url) if url != path else None
            for target in filter(None, [url, bad_url]):
                if method == "PUT":
                    r = client.put(target, params={k: value for k in ("kind", "version", "platform", "arch",
                                                                       "format", "name")},
                                   content=b"MZ", headers={"x-csrf-token": csrf})
                else:
                    r = client.post(target, data={**data, "csrf": csrf}, follow_redirects=False)
                if r.status_code >= 500:
                    failures.append((method, target[:80], r.status_code))
        assert client.get("/admin/").status_code == 200   # still signed in: every route was really reached
        assert not failures, failures


def test_sweep_covers_the_admin_forms():
    paths = {p for _m, p in _admin_routes()}
    assert len(paths) > 60
    assert "/admin/notifications/email" in paths and "/admin/blocked-ips/ban" in paths
