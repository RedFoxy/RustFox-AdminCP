import re
import time
from pathlib import Path

import httpx
from starlette.requests import Request

from app import client_delivery as cd
from app.config import get_settings
from app.models import AdminLog
from app.settings_store import get_value, put_value
from conftest import admin_login, get_csrf, make_user

URL = "/admin/client/delivery"


def _req():
    return Request({"type": "http", "headers": [], "method": "GET", "path": "/"})


def _file(rel="custom/v1.5.5+001/a b.exe"):
    p = Path(get_settings().clients_dir) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"MZdata")
    return p


def _set(db, mode, value=""):
    put_value(db, "clients.delivery", mode)
    put_value(db, "clients.nginx_prefix" if mode == "nginx" else "clients.apache_dir", value)
    db.commit()


def _login(client, db):
    make_user(db)
    admin_login(client, db)
    return get_csrf(client.get("/admin/client").text)


def _probe_dir():
    d = Path(get_settings().clients_dir) / ".probe"
    return list(d.iterdir()) if d.exists() else []


class _Resp:
    def __init__(self, content, status=200):
        self.content, self.status_code = content, status


def _fake_http(monkeypatch, responder):
    class C:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, **kw):
            return responder(url)
    monkeypatch.setattr(cd, "http_client", lambda: C())


def test_nginx_header(db):
    _set(db, "nginx", "/rustfox-clients-internal/")
    r = cd.send_file(_req(), _file(), "a b.exe")
    assert r.body == b""
    assert r.headers["x-accel-redirect"] == "/rustfox-clients-internal/custom/v1.5.5%2B001/a%20b.exe"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["content-type"].startswith("application/")


def test_apache_header(db):
    _set(db, "apache", "/opt/x/clients")
    r = cd.send_file(_req(), _file("custom/v1.5.5+001/a.exe"), "a.exe")
    assert r.body == b"" and r.headers["x-sendfile"] == "/opt/x/clients/custom/v1.5.5+001/a.exe"


def test_non_ascii_name_gets_filename_star(db):
    _set(db, "apache", "/opt/x/clients")
    r = cd.send_file(_req(), _file("custom/v1/a.exe"), "caffè.exe")
    assert "filename*=UTF-8''caff%C3%A8.exe" in r.headers["content-disposition"]


def test_panel_mode_streams_file(db):
    r = cd.send_file(_req(), _file(), "a b.exe")
    assert "x-accel-redirect" not in r.headers and r.path.name == "a b.exe"


def test_cannot_enable_without_test(client, db):
    csrf = _login(client, db)
    r = client.post(URL, data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "/rustfox-clients-internal/"})
    assert r.status_code == 400
    assert get_value(db, "clients.delivery") in ("", "panel")


def test_invalid_values_rejected(client, db):
    csrf = _login(client, db)
    for data in ({"mode": "nginx", "nginx_prefix": "/x/../"}, {"mode": "nginx", "nginx_prefix": "x/"},
                 {"mode": "apache", "apache_dir": "rel/dir"}, {"mode": "apache", "apache_dir": "/a/../b"}):
        assert client.post("/admin/client/delivery/test", data={"csrf": csrf, **data}).status_code == 400


def test_probe_success_enables(client, db, monkeypatch):
    csrf = _login(client, db)
    seen = {}

    def responder(url):
        name = url.rsplit("/", 1)[1]
        seen["url"] = url
        seen["setting"] = get_value(db, "clients.delivery_probe")
        return _Resp((Path(get_settings().clients_dir) / ".probe" / name).read_bytes())
    _fake_http(monkeypatch, responder)
    ok, msg = cd.run_proxy_test(db, "nginx", "/rustfox-clients-internal/")
    assert ok, msg
    assert seen["url"].startswith("https://testserver/clients/probe/")
    assert seen["setting"] == "nginx|/rustfox-clients-internal/"
    assert get_value(db, "clients.delivery_probe") == "" and _probe_dir() == []
    r = client.post(URL, data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "/rustfox-clients-internal/"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert get_value(db, "clients.delivery") == "nginx"
    # a different prefix is a different configuration: needs its own test
    r = client.post(URL, data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "/other/"})
    assert r.status_code == 400
    # back to the panel is always allowed
    assert client.post(URL, data={"csrf": csrf, "mode": "panel"}, follow_redirects=False).status_code == 303
    assert get_value(db, "clients.delivery") == "panel"


def test_old_test_expires(client, db):
    csrf = _login(client, db)
    put_value(db, "clients.delivery_test_ok", f"nginx|/p/|{int(time.time()) - 11 * 60}")
    db.commit()
    assert client.post(URL, data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "/p/"}).status_code == 400


def test_probe_mismatch_fails(db, monkeypatch):
    _fake_http(monkeypatch, lambda url: _Resp(b"different"))
    ok, msg = cd.run_proxy_test(db, "apache", "/opt/x/clients")
    assert not ok and str(msg)
    assert get_value(db, "clients.delivery_test_ok") == ""
    assert get_value(db, "clients.delivery_probe") == "" and _probe_dir() == []


def test_probe_network_error_fails_and_cleans(db, monkeypatch):
    def boom(url):
        raise httpx.ConnectError("nope")
    _fake_http(monkeypatch, boom)
    ok, _ = cd.run_proxy_test(db, "nginx", "/p/")
    assert not ok and _probe_dir() == [] and get_value(db, "clients.delivery_probe") == ""


def test_probe_route_uses_mode_under_test(client, db):
    d = Path(get_settings().clients_dir) / ".probe"
    d.mkdir(parents=True, exist_ok=True)
    (d / "abc.bin").write_bytes(b"1234")
    assert client.get("/clients/probe/abc.bin").status_code == 404          # no probe running
    put_value(db, "clients.delivery_probe", "nginx|/p/")
    db.commit()
    r = client.get("/clients/probe/abc.bin")
    assert r.headers["x-accel-redirect"] == "/p/.probe/abc.bin"
    for bad in ("..%2Fx.bin", "missing.bin", "a.exe"):
        assert client.get("/clients/probe/" + bad).status_code == 404


def test_test_route_audits_and_failure_page(client, db, monkeypatch):
    csrf = _login(client, db)
    _fake_http(monkeypatch, lambda url: _Resp(b""))
    r = client.post("/admin/client/delivery/test", data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "/p/"})
    assert r.status_code == 400 and "banner err" in r.text
    assert any(a.action == "client_delivery_test" and "fail" in a.detail for a in db.query(AdminLog))
    _fake_http(monkeypatch, lambda url: _Resp((Path(get_settings().clients_dir) / ".probe" / url.rsplit("/", 1)[1]).read_bytes()))
    r = client.post("/admin/client/delivery/test", data={"csrf": csrf, "mode": "nginx", "nginx_prefix": "/p/"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert any(a.action == "client_delivery_test" and "ok" in a.detail for a in db.query(AdminLog))
