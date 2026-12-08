"""First start: admin created with the password in the logs, mandatory change, .env check."""
import logging
import re

import pyotp
from fastapi.testclient import TestClient

from app import bootstrap, config
from app.main import app
from app.models import User
from conftest import get_csrf, get_pre



def _real_ensure():
    import importlib
    return importlib.reload(bootstrap).ensure_first_admin


def test_first_start_creates_admin_and_logs_password(db, caplog, monkeypatch):
    ensure = _real_ensure()
    monkeypatch.setattr(bootstrap, "ensure_first_admin", ensure)
    monkeypatch.setenv("FIRST_ADMIN_USERNAME", "Mario.Rossi")
    monkeypatch.setenv("FIRST_ADMIN_EMAIL", "mario@example.com")
    with caplog.at_level(logging.WARNING, logger="rustfox.install"):
        with TestClient(app):
            pass
    u = db.query(User).one()
    assert u.username == "mario.rossi" and u.is_admin and u.must_change_password and not u.totp_enabled
    assert u.verification_exempt and u.email == "mario@example.com" and not u.email_verified_at
    pw = re.search(r"password: (\S+)", caplog.text).group(1)
    assert len(pw) >= 16
    assert ensure(db) is None and db.query(User).count() == 1   # recreates nothing


def test_guessable_or_missing_first_admin_gets_random_name(db, monkeypatch):
    ensure = _real_ensure()
    monkeypatch.setenv("FIRST_ADMIN_USERNAME", "admin")
    ensure(db)
    name = db.query(User).one().username
    assert re.fullmatch(r"adm-[0-9a-f]{8}", name)
    from app.accounts import username_problem
    assert username_problem(None, "root", admin=True) and username_problem(None, "a")
    assert not username_problem(None, "gianni.it", admin=True) and not username_problem(None, "root")


def test_forced_password_change_after_first_login(db, monkeypatch):
    ensure = _real_ensure()
    monkeypatch.setenv("FIRST_ADMIN_USERNAME", "admin")  # not accepted: random name
    pw = ensure(db)
    name = db.query(User).one().username
    with TestClient(app, headers={"Origin": "http://testserver"}) as c:
        r = c.post("/admin/login", data={"username": name, "password": pw, "pre": get_pre(c),
                                         "cf-turnstile-response": "ok"}, follow_redirects=False)
        assert r.headers["location"] == "/admin/2fa/setup"
        page = c.get("/admin/2fa/setup").text
        secret = re.search(r"secret=([A-Z2-7]+)", page) or re.search(r'class="secret[^"]*">([A-Z2-7 ]+)<', page)
        secret = secret.group(1).replace(" ", "")
        r = c.post("/admin/2fa/setup", data={"code": pyotp.TOTP(secret).now(), "csrf": get_csrf(page)},
                   follow_redirects=False)
        assert r.status_code == 303
        # any page leads to the password change
        for url in ("/admin/", "/admin/users", "/admin/settings"):
            r = c.get(url, follow_redirects=False)
            assert r.headers["location"] == "/admin/password-change", url
        page = c.get("/admin/password-change")
        csrf = get_csrf(page.text)
        assert c.post("/admin/users/new", data={"username": "x", "password": "y" * 20, "csrf": csrf}).status_code == 403
        assert c.post("/admin/password-change", data={"password": "short", "password2": "short", "csrf": csrf}).status_code == 400
        assert c.post("/admin/password-change", data={"password": pw, "password2": pw, "csrf": csrf}).status_code == 400
        new = "una password nuova e lunga"
        assert c.post("/admin/password-change", data={"password": new, "password2": new + "x", "csrf": csrf}).status_code == 400
        r = c.post("/admin/password-change", data={"password": new, "password2": new, "csrf": csrf}, follow_redirects=False)
        assert r.headers["location"] == "/admin/?m=pwd"
        assert c.get("/admin/users").status_code == 200
    db.expire_all()
    assert not db.query(User).one().must_change_password


def test_admin_created_user_must_change(client, db):
    from conftest import admin_login, make_user
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/users/new").text)
    client.post("/admin/users/new", data={"username": "mario", "password": "password provvisoria", "must_change": "1",
                                          "email": "mario@example.org", "csrf": csrf})
    client.post("/admin/users/new", data={"username": "luigi", "password": "password provvisoria",
                                          "email": "luigi@example.org", "csrf": csrf})
    db.expire_all()
    assert db.query(User).filter_by(username="mario").one().must_change_password
    assert not db.query(User).filter_by(username="luigi").one().must_change_password


def test_config_problems():
    base = config.base_settings()
    from dataclasses import replace
    assert config.config_problems(base) == []
    assert len(config.config_problems(replace(base, public_url="", id_server=""))) == 2
    assert config.config_problems(replace(base, public_url="https://x.example.com/admin"))
    assert config.config_problems(replace(base, public_url="http://x.example.com", cookie_secure=True))
