import os
import re
from urllib.parse import urljoin
from pathlib import Path

from app import client_store as cs
from app.config import get_settings
from app.settings_store import put_value

BODY = {"os": "windows", "os_version": "10", "arch": "x86_64", "device_id": [1, 2], "typ": "rustdesk-client"}
R = "/rustdesk/rustdesk/releases"


def _publish(db, version="1.5.5+002", names=("rustdesk-1.5.5+002.exe",)):
    for i, name in enumerate(names):
        tmp = Path(get_settings().clients_dir) / f"tmp-{os.urandom(4).hex()}"
        tmp.write_bytes(b"MZ" + name.encode())
        cs.add_file(db, "custom", version, ("windows", "linux")[i], "x86_64", ("exe", "deb")[i], name, tmp, 10, "b" * 64, "a")
    rel = db.query(cs.ClientRelease).filter_by(version=version).one()
    cs.publish(db, rel.id)
    return rel


def _base(db):
    return "/updates/" + cs.update_token(db)


def test_wrong_token_404(client, db):
    rel = _publish(db)
    bad = "/updates/nope"
    assert client.post(bad + "/api/version/latest", json=BODY).status_code == 404
    assert client.get(f"{bad}{R}/tag/{rel.release_id}").status_code == 404
    assert client.get(f"{bad}{R}/download/{rel.release_id}/rustdesk-update.json").status_code == 404


def test_latest_points_to_published_custom(client, db):
    rel = _publish(db)
    r = client.post(_base(db) + "/api/version/latest", json=BODY)
    assert r.status_code == 200
    assert r.json() == {"url": f"{cs.update_base_url(db)}{R}/tag/v1.5.5+002"}
    assert rel.release_id == "v1.5.5+002"


def test_latest_without_release(client, db):
    r = client.post(_base(db) + "/api/version/latest", json=BODY)
    assert r.status_code == 200 and r.json() == {"url": ""}
    assert client.post(_base(db) + "/api/version/latest").json() == {"url": ""}  # no body at all


def test_latest_ignores_mode(client, db):
    _publish(db)
    put_value(db, "clients.mode", "official")
    db.commit()
    assert client.post(_base(db) + "/api/version/latest", json=BODY).json()["url"].endswith("/tag/v1.5.5+002")


def test_metadata_sig_and_file_served(client, db):
    rel = _publish(db)
    d = cs.release_dir("custom", rel.release_id)
    for name in ("rustdesk-update.json", "rustdesk-update.json.sig"):
        r = client.get(f"{_base(db)}{R}/download/{rel.release_id}/{name}")
        assert r.status_code == 200 and r.content == (d / name).read_bytes()
    r = client.get(f"{_base(db)}{R}/download/{rel.release_id}/rustdesk-1.5.5+002.exe")
    assert r.status_code == 200 and r.content == b"MZrustdesk-1.5.5+002.exe"


def test_tag_page_lists_files(client, db):
    rel = _publish(db, names=("rustdesk-1.5.5+002.exe", "rustdesk-1.5.5+002.deb"))
    r = client.get(f"{_base(db)}{R}/tag/{rel.release_id}")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    tag_url = f"https://testserver{_base(db)}{R}/tag/{rel.release_id}"
    for f in rel.files:
        assert f'>{f.file_name}</a>' in r.text
        href = re.search(r'<a href="([^"]+)">' + re.escape(f.file_name) + "</a>", r.text).group(1)
        got = client.get(urljoin(tag_url, href))  # the link must resolve to a working download
        assert got.status_code == 200 and got.content == b"MZ" + f.file_name.encode()


def test_unpublished_or_traversal_404(client, db):
    old = _publish(db, "1.5.5+001")
    new = _publish(db, "1.5.5+002")
    b = _base(db)
    assert client.get(f"{b}{R}/tag/{old.release_id}").status_code == 404
    assert client.get(f"{b}{R}/download/{old.release_id}/rustdesk-update.json").status_code == 404
    assert client.get(f"{b}{R}/download/{new.release_id}/rustdesk-update.json").status_code == 200
    assert client.get(f"{b}{R}/download/..%2f/x").status_code == 404
    assert client.get(f"{b}{R}/download/v1.5.5+001/../x").status_code == 404
    assert client.get(f"{b}{R}/download/{new.release_id}/missing.exe").status_code == 404
    assert client.get(f"{b}{R}/download/{new.release_id}/..%2f..%2fetc%2fpasswd").status_code == 404
    assert client.get(f"{b}{R}/tag/..%2f").status_code == 404


def test_latest_empty_when_public_url_unsuitable(client, db, monkeypatch):
    from dataclasses import replace
    _publish(db)
    base = _base(db)
    for url in ("https://testserver:8443", "http://testserver"):
        monkeypatch.setattr(cs, "get_settings", lambda u=url: replace(get_settings(), public_url=u))
        assert client.post(base + "/api/version/latest", json=BODY).json() == {"url": ""}


def test_update_card_warns_about_port(db, monkeypatch):
    from dataclasses import replace
    from conftest import admin_login, make_user
    from fastapi.testclient import TestClient
    from app.main import app
    monkeypatch.setattr(cs, "get_settings", lambda: replace(get_settings(), public_url="https://testserver:8443"))
    make_user(db)
    c = TestClient(app, headers={"Origin": "http://testserver"})
    admin_login(c, db)
    page = c.get("/admin/client").text
    assert "has a port in it" in page and "/updates/" not in page
