import pyotp

from app.models import AdminSession, LoginAttempt, User
from conftest import ADMIN_PW, admin_login, get_csrf, get_pre, make_user


def _login(client, username="admin", pw=ADMIN_PW, captcha="ok"):
    pre = get_pre(client)
    return client.post("/admin/login", data={"username": username, "password": pw, "pre": pre,
                                             "cf-turnstile-response": captcha}, follow_redirects=False)


def test_pages_require_login(client):
    r = client.get("/admin/devices", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/login"


def test_full_login_flow(client, db):
    make_user(db)
    admin_login(client, db)
    r = client.get("/admin/")
    assert r.status_code == 200 and "Overview" in r.text
    assert r.headers["content-security-policy"].startswith("default-src 'self'")


def test_captcha_required(client, db):
    make_user(db)
    r = _login(client, captcha="bad")
    assert r.status_code == 400
    assert db.query(AdminSession).count() == 0


def test_wrong_password_and_lockout(client, db):
    make_user(db)
    for _ in range(5):
        assert _login(client, pw="wrong password!!").status_code == 400
    db.expire_all()
    assert db.query(User).one().locked_until is not None
    # stays locked even with the correct password
    assert _login(client).status_code == 400


def test_disabled_user_cannot_login(client, db):
    u = make_user(db, username="mario", admin=False)
    u.active = False
    db.commit()
    assert _login(client, username="mario").status_code == 400


def test_password_alone_is_not_enough(client, db):
    make_user(db)
    assert _login(client).status_code == 303
    r = client.get("/admin/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/login"


def test_totp_wrong_code_kills_session_after_5(client, db):
    make_user(db)
    _login(client)
    csrf = get_csrf(client.get("/admin/2fa").text)
    for _ in range(4):
        assert client.post("/admin/2fa", data={"code": "000000", "csrf": csrf}).status_code == 400
    r = client.post("/admin/2fa", data={"code": "000000", "csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/admin/login"
    assert db.query(AdminSession).count() == 0


def test_totp_code_cannot_be_reused(client, db):
    u = make_user(db)
    admin_login(client, db)
    client.cookies.clear()
    _login(client)
    csrf = get_csrf(client.get("/admin/2fa").text)
    code = pyotp.TOTP(u.totp_secret).now()
    assert client.post("/admin/2fa", data={"code": code, "csrf": csrf}).status_code == 400


def test_first_login_forces_totp_setup(client, db):
    make_user(db, totp=False)
    r = _login(client)
    assert r.headers["location"] == "/admin/2fa/setup"
    page = client.get("/admin/2fa/setup").text
    import re
    secret = re.search(r'<code class="secret">([A-Z2-7]+)</code>', page).group(1)
    r = client.post("/admin/2fa/setup", data={"code": pyotp.TOTP(secret).now(), "csrf": get_csrf(page)},
                    follow_redirects=False)
    assert r.headers["location"] == "/admin/"
    db.expire_all()
    assert db.query(User).one().totp_enabled


def test_csrf_and_origin_enforced(client, db):
    make_user(db)
    admin_login(client, db)
    assert client.post("/admin/groups/new", data={"name": "x", "csrf": "nope"}).status_code == 403
    csrf = get_csrf(client.get("/admin/groups").text)
    r = client.post("/admin/groups/new", data={"name": "x", "csrf": csrf}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/admin/groups/new", data={"name": "x", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303


def test_login_form_needs_pre_cookie(client, db):
    make_user(db)
    r = client.post("/admin/login", data={"username": "admin", "password": ADMIN_PW, "pre": "forged",
                                          "cf-turnstile-response": "ok"})
    assert r.status_code == 400
    assert db.query(LoginAttempt).count() == 0


def test_logout(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/").text)
    client.post("/admin/logout", data={"csrf": csrf})
    assert client.get("/admin/", follow_redirects=False).status_code == 303


def test_referrer_policy_keeps_origin():
    # with "no-referrer" browsers send "Origin: null" on form POSTs and the login is rejected
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        assert c.get("/admin/login").headers["referrer-policy"] == "same-origin"


def test_null_origin_rejected(client, db):
    make_user(db)
    pre = get_pre(client)
    r = client.post("/admin/login", data={"username": "admin", "password": ADMIN_PW, "pre": pre,
                                          "cf-turnstile-response": "ok"}, headers={"Origin": "null"})
    assert r.status_code == 400
