import os
import re
import tempfile

import pyotp
import pytest

_tmp = tempfile.mkdtemp()
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_tmp}/test.db",
    "COOKIE_SECURE": "false",
    "PUBLIC_URL": "https://testserver",
    "ID_SERVER": "rustdesk.example.com",
    "KEY_FILE": os.path.join(_tmp, "id_ed25519.pub"),
    "UPDATE_KEY_FILE": os.path.join(_tmp, "update-signing.key"),
    "CLIENTS_DIR": os.path.join(_tmp, "clients"),
    "SECURITY_LOG_FILE": os.path.join(_tmp, "logs", "security.log"),
})
with open(os.environ["KEY_FILE"], "w") as f:
    f.write("TESTKEYabc123=\n")

from fastapi.testclient import TestClient  # noqa: E402

from app import turnstile  # noqa: E402
from app.db import Base, SessionLocal, get_engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402
from app.security import hash_password  # noqa: E402

ADMIN_PW = "correct horse battery staple"
USER_PW = "another long password 42"
DEV = {"id": "123456789", "uuid": "dXVpZA=="}   # a RustDesk device as the client reports it


@pytest.fixture(autouse=True)
def fresh_db(monkeypatch):
    import shutil
    if os.path.exists(os.environ["UPDATE_KEY_FILE"]):
        os.remove(os.environ["UPDATE_KEY_FILE"])
    shutil.rmtree(os.environ["CLIENTS_DIR"], ignore_errors=True)
    os.makedirs(os.environ["CLIENTS_DIR"])
    eng = get_engine()
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)

    from app import bootstrap, config, security_log, settings_store
    security_log.reset()
    security_log._state["warned"] = False
    shutil.rmtree(os.path.dirname(os.environ["SECURITY_LOG_FILE"]), ignore_errors=True)
    config.apply_overrides({})
    monkeypatch.setattr(bootstrap, "ensure_first_admin", lambda db: None)  # tests create their own users

    from app import ipguard, notify_send, official_mirror
    ipguard.reset()   # counters, bans and lists in memory: each test starts clean
    official_mirror.reset_net_state()

    async def no_sender():   # the tests run the sending rounds themselves, never in the background
        return None
    monkeypatch.setattr(notify_send, "notify_loop", no_sender)
    settings_store._loaded_at = 0.0

    async def fake_verify(token, ip, action="admin_login", secret=None):
        return token == "ok"
    monkeypatch.setattr(turnstile, "verify", fake_verify)
    yield


@pytest.fixture
def db():
    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture
def client():
    with TestClient(app, headers={"Origin": "http://testserver"}) as c:
        yield c


def make_user(db, username="admin", pw=ADMIN_PW, admin=True, totp=True, group_id=None, verified=True):
    from app.db import utcnow
    u = User(username=username, password_hash=hash_password(pw), is_admin=admin, group_id=group_id,
             email=f"{username}@example.com", email_verified_at=utcnow() if verified else None)
    if totp:
        u.totp_secret = pyotp.random_base32()
        u.totp_enabled = True
    db.add(u)
    db.commit()
    if group_id is not None:
        from app.models import UserGroup
        db.add(UserGroup(user_id=u.id, group_id=group_id))
        u.primary_group_id = group_id
        db.commit()
    return u


def get_pre(client, url="/admin/login"):
    """The one-off value of a public form (sign-in, download, password reset...)."""
    r = client.get(url)
    assert r.status_code == 200
    return re.search(r'name="pre" value="([^"]+)"', r.text).group(1)


def get_csrf(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def post_login(client, username="admin", pw=ADMIN_PW, captcha="ok"):
    """First step of the panel sign-in: username, password and captcha."""
    return client.post("/admin/login", data={"username": username, "password": pw, "pre": get_pre(client),
                                             "cf-turnstile-response": captcha}, follow_redirects=False)


def admin_login(client, db, username="admin"):
    u = db.query(User).filter_by(username=username).one()
    r = post_login(client, username)
    assert r.status_code == 303 and r.headers["location"] == "/admin/2fa"
    page = client.get("/admin/2fa")
    code = pyotp.TOTP(u.totp_secret).now()
    r = client.post("/admin/2fa", data={"code": code, "csrf": get_csrf(page.text)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/"
    return client


@pytest.fixture
def mail_on(db, monkeypatch):
    """Outgoing email set up (saved like the panel does, so a settings reload keeps it); nothing is really
    sent: the list returned collects (to, subject, body, lang)."""
    from app import mailer, settings_store
    settings_store.put_value(db, settings_store.PREFIX + "smtp_host", "smtp.example.com")
    settings_store.put_value(db, settings_store.PREFIX + "smtp_from", "RustFox <noreply@example.com>")
    db.commit()
    settings_store.load(db)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda to, subject, body, lang="en", s=None: sent.append((to, subject, body, lang)))
    return sent
