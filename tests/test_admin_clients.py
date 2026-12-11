import asyncio
import json
import os
import re
from pathlib import Path

from app import client_store as cs
from app import update_signing
from app.config import get_settings
from app.models import AdminLog, ClientFile, ClientRelease
from conftest import admin_login, get_csrf, make_user

URL = "/admin/client/upload"


def _login(client, db):
    make_user(db)
    admin_login(client, db)
    return get_csrf(client.get("/admin/client").text)


def _q(version="1.5.5+001", name="rustdesk-1.5.5.exe", kind="custom", platform="windows", arch="x86_64", fmt="exe"):
    return {"kind": kind, "version": version, "platform": platform, "arch": arch, "format": fmt, "name": name}


def _put(client, csrf, body=b"MZ" + b"x" * 100, **kw):
    headers = {"X-CSRF-Token": csrf} if csrf else {}
    return client.put(URL, params=_q(**kw), content=body, headers=headers)


def _incoming():
    d = Path(get_settings().clients_dir) / ".incoming"
    return list(d.iterdir()) if d.exists() else []


def _actions(db):
    return [a.action for a in db.query(AdminLog).all()]


def test_page_requires_admin(client, db):
    make_user(db, "bob", admin=False)
    admin_login(client, db, "bob")
    r = client.get("/admin/client", follow_redirects=False)
    assert r.status_code in (303, 403)
    r = client.put(URL, params=_q(), content=b"MZ", headers={"X-CSRF-Token": "x"})
    assert r.status_code == 403


def test_upload_custom_and_publish(client, db):
    csrf = _login(client, db)
    r = _put(client, csrf)
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert "rustdesk-1.5.5.exe" in client.get("/admin/client").text
    assert not _incoming()
    rel = db.query(ClientRelease).one()
    r = client.post(f"/admin/client/release/{rel.id}/publish", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(rel)
    assert rel.published
    assert {"client_upload", "client_publish"} <= set(_actions(db))


def test_upload_rejects_wrong_type_and_leaves_nothing(client, db):
    csrf = _login(client, db)
    r = _put(client, csrf, body=b"PK\x03\x04junk")
    assert r.status_code == 400 and r.json()["error"]
    assert not _incoming()
    assert db.query(ClientFile).count() == 0


def test_upload_rejects_bad_fields_and_cleans_up(client, db):
    csrf = _login(client, db)
    assert _put(client, csrf, platform="beos").status_code == 400
    assert _put(client, csrf, arch="mips").status_code == 400
    assert _put(client, csrf, fmt="iso").status_code == 400
    r = _put(client, csrf, name="rustdesk-update.json")   # reserved name
    assert r.status_code == 400
    assert _put(client, csrf, version="1.5.5").status_code == 400   # custom needs a build number
    assert not _incoming() and db.query(ClientFile).count() == 0
    assert _put(client, csrf).status_code == 200
    assert _put(client, csrf).status_code == 400   # duplicate: add_file raises, temp file removed
    assert not _incoming()


def test_upload_too_large(client, db):
    from app import config
    config.apply_overrides({"client_upload_max_mb": 1})
    csrf = _login(client, db)
    r = _put(client, csrf, body=b"MZ" + b"0" * (2 * 1024 * 1024))
    assert r.status_code == 413 and r.json()["error"]
    assert not _incoming() and db.query(ClientFile).count() == 0


def test_upload_requires_csrf(client, db):
    _login(client, db)
    assert _put(client, None).status_code == 403
    assert _put(client, "wrong").status_code == 403
    assert db.query(ClientFile).count() == 0


def test_upload_interrupted_leaves_nothing(client, db):
    from app.main import app
    csrf = _login(client, db)
    cookie = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "PUT", "scheme": "http",
             "path": URL, "raw_path": URL.encode(), "root_path": "",
             "query_string": "&".join(f"{k}={v}" for k, v in _q().items()).replace("+", "%2B").encode(),
             "headers": [(b"host", b"testserver"), (b"origin", b"http://testserver"), (b"cookie", cookie.encode()),
                         (b"x-csrf-token", csrf.encode())],
             "client": ("127.0.0.1", 1), "server": ("testserver", 80)}
    events = [{"type": "http.request", "body": b"MZ" + b"y" * 5000, "more_body": True},
              {"type": "http.disconnect"}]
    sent = []

    async def receive():
        return events.pop(0) if events else {"type": "http.disconnect"}

    async def send(msg):
        sent.append(msg)

    asyncio.run(app(scope, receive, send))
    assert not _incoming()
    assert db.query(ClientFile).count() == 0


def test_mode_needs_files(client, db):
    csrf = _login(client, db)
    r = client.post("/admin/client/mode", data={"csrf": csrf, "mode": "custom"})
    assert r.status_code == 400 and 'class="banner err"' in r.text
    assert cs.get_mode(db) == "official"
    assert client.post("/admin/client/mode", data={"csrf": csrf, "mode": "bogus"}).status_code == 400
    _put(client, csrf)
    rel = db.query(ClientRelease).one()
    client.post(f"/admin/client/release/{rel.id}/publish", data={"csrf": csrf})
    r = client.post("/admin/client/mode", data={"csrf": csrf, "mode": "custom"}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert cs.get_mode(db) == "custom" and "client_mode" in _actions(db)


def test_update_info_shown(client, db):
    csrf = _login(client, db)
    page = client.get("/admin/client").text
    assert cs.update_base_url(db) in page and update_signing.public_key_b64() in page
    assert "X.Y.Z+001" in page
    _put(client, csrf, version="1.5.5+002")
    page = client.get("/admin/client").text
    assert cs.next_custom_version(db, "1.5.5") == "1.5.5+003" and "1.5.5+003" in page
    from app.settings_store import put_value
    put_value(db, "clients.official_latest_seen", "1.6.0")
    db.commit()
    page = client.get("/admin/client").text
    assert "1.5.5+003" in page and "1.6.0+001" in page


def test_rotate_token_and_key(client, db):
    csrf = _login(client, db)
    _put(client, csrf)
    rel = db.query(ClientRelease).one()
    client.post(f"/admin/client/release/{rel.id}/publish", data={"csrf": csrf})
    token, key = cs.update_token(db), update_signing.public_key_b64()
    d = cs.release_dir("custom", rel.release_id)
    assert client.post("/admin/client/update-token/rotate", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    db.expire_all()
    assert cs.update_token(db) != token
    assert cs.update_token(db) in (d / "rustdesk-update.json").read_text()
    assert client.post("/admin/client/update-key/rotate", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert update_signing.public_key_b64() != key
    sig = json.loads((d / "rustdesk-update.json.sig").read_text())
    assert update_signing.verify_metadata((d / "rustdesk-update.json").read_bytes(),
                                          (d / "rustdesk-update.json.sig").read_bytes(), "custom-update",
                                          update_signing.public_key_bytes())
    assert sig["key_id"] == "custom-update"
    assert {"client_update_token_rotate", "client_update_key_rotate"} <= set(_actions(db))


def test_delete_file_and_row(client, db):
    csrf = _login(client, db)
    _put(client, csrf, version="1.5.5+001")
    _put(client, csrf, version="1.5.5+001", name="rustdesk-1.5.5.msi", fmt="msi", body=bytes.fromhex("D0CF11E0A1B11AE1") + b"1")
    _put(client, csrf, version="1.5.5+002")
    r1, r2 = db.query(ClientRelease).order_by(ClientRelease.id).all()
    id1, id2 = r1.id, r2.id
    f = r1.files[0]
    assert client.post(f"/admin/client/file/{f.id}/delete", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    db.expire_all()
    assert len(db.get(ClientRelease, id1).files) == 1
    client.post(f"/admin/client/release/{id2}/publish", data={"csrf": csrf})
    r = client.post(f"/admin/client/release/{id2}/delete", data={"csrf": csrf})
    assert r.status_code == 400 and 'class="banner err"' in r.text
    assert client.post(f"/admin/client/release/{id1}/delete", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    db.expire_all()
    assert db.get(ClientRelease, id1) is None and db.get(ClientRelease, id2)
    assert {"client_file_delete", "client_release_delete"} <= set(_actions(db))


def test_parse_endpoint_and_existing_routes(client, db):
    csrf = _login(client, db)
    r = client.get("/admin/client/parse", params={"name": "rustdesk-1.5.5-x86_64.exe", "kind": "custom"})
    j = r.json()
    assert j["platform"] == "windows" and j["arch"] == "x86_64" and j["next_version"] == "1.5.5+001"
    r = client.get("/admin/client/parse", params={"name": "rustdesk-1.5.5+002-x86_64.exe", "kind": "custom"})
    assert r.json()["next_version"] == "1.5.5+002"
    assert client.get("/admin/client/parse", params={"name": "a.exe"}).status_code == 200
    assert client.get("/admin/client/install-rustdesk.zip").status_code == 200
    r = client.post("/admin/client/download", data={"csrf": csrf, "enable": "1"}, follow_redirects=False)
    assert r.status_code == 303
