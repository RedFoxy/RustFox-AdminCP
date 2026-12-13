"""Email verification and password recovery."""
import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app import accounts, config, mailer
from app.db import utcnow
from app.main import app
from app.models import AdminSession, ClientToken, EmailToken, User
from conftest import USER_PW, admin_login, get_csrf, get_pre, make_user
from test_api import login

MAIL = {"smtp_host": "smtp.example.com", "smtp_from": "RustFox <noreply@example.com>"}


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    config.apply_overrides(MAIL)
    monkeypatch.setattr(mailer, "send", lambda to, subject, body, lang="en": sent.append((to, subject, body)))
    return sent


def anon():
    return TestClient(app, headers={"Origin": "http://testserver"})


def link_token(body, path):
    m = re.search(re.escape(path) + r"#t=([A-Za-z0-9_-]+)", body)
    assert m, body
    return m.group(1)


def create_user_via_panel(client, db, email="mario@example.org"):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/users/new").text)
    r = client.post("/admin/users/new", data={"username": "mario", "password": USER_PW, "email": email, "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303 and "verify_sent" in r.headers["location"]
    return db.query(User).filter_by(username="mario").one()


def test_verification_flow(client, db, outbox):
    u = create_user_via_panel(client, db)
    assert not u.email_verified_at and not accounts.can_use_account(u)
    to, subject, body = outbox[-1]
    assert to == "mario@example.org" and "confirm" in subject
    tok = link_token(body, accounts.VERIFY_PATH)
    assert db.query(EmailToken).one().token_hash != tok            # only the hash is stored
    assert "error" in login(client).json()                         # not verified: no client access
    with anon() as c:
        page = c.get(accounts.VERIFY_PATH)
        assert tok not in page.text and "link-token.js" in page.text
        pre = re.search(r'name="pre" value="([^"]+)"', page.text).group(1)
        assert c.post(accounts.VERIFY_PATH, data={"token": "x" * 43, "pre": pre}).status_code == 400
        r = c.post(accounts.VERIFY_PATH, data={"token": tok, "pre": get_pre(c, accounts.VERIFY_PATH)})
        assert r.status_code == 200 and "Address confirmed" in r.text
        # single use
        assert c.post(accounts.VERIFY_PATH, data={"token": tok, "pre": get_pre(c, accounts.VERIFY_PATH)}).status_code == 400
    db.expire_all()
    assert db.get(User, u.id).email_verified_at
    assert "access_token" in login(client).json()


def test_verify_requires_form_protection(client, db, outbox):
    create_user_via_panel(client, db)
    tok = link_token(outbox[-1][2], accounts.VERIFY_PATH)
    with TestClient(app, headers={"Origin": "https://evil.example.net"}) as c:
        assert c.post(accounts.VERIFY_PATH, data={"token": tok, "pre": "x"}).status_code == 400
    db.expire_all()
    assert not db.query(User).filter_by(username="mario").one().email_verified_at


def test_change_email_keeps_old_until_confirmed(client, db, outbox):
    u = create_user_via_panel(client, db)
    u.email_verified_at = utcnow()
    db.commit()
    page = client.get(f"/admin/users/{u.id}")
    csrf = get_csrf(page.text)
    client.post(f"/admin/users/{u.id}", data={"email": "nuovo@example.org", "active": "1", "csrf": csrf})
    db.expire_all()
    u = db.get(User, u.id)
    assert u.email == "mario@example.org" and u.pending_email == "nuovo@example.org" and accounts.can_use_account(u)
    tok = link_token(outbox[-1][2], accounts.VERIFY_PATH)
    assert outbox[-1][0] == "nuovo@example.org"
    with anon() as c:
        c.post(accounts.VERIFY_PATH, data={"token": tok, "pre": get_pre(c, accounts.VERIFY_PATH)})
    db.expire_all()
    u = db.get(User, u.id)
    assert u.email == "nuovo@example.org" and u.pending_email == ""


def test_duplicate_email_rejected(client, db, outbox):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/users/new").text)
    r = client.post("/admin/users/new", data={"username": "mario", "password": USER_PW, "email": "ADMIN@example.com",
                                              "csrf": csrf})
    assert r.status_code == 400 and "already has that email" in r.text


def test_unverified_user_cannot_enter_panel(client, db, outbox):
    make_user(db, "mario", admin=False, verified=False)
    with anon() as c:
        pre = get_pre(c, "/admin/login")
        r = c.post("/admin/login", data={"username": "mario", "password": "correct horse battery staple", "pre": pre,
                                         "cf-turnstile-response": "ok"}, follow_redirects=False)
        assert r.status_code == 400 and "isn&#39;t active yet" in r.text
    assert outbox and outbox[-1][0] == "mario@example.com"          # verification email resent


def test_exempt_user_can_login_without_verification(client, db):
    u = make_user(db, "capo", verified=False)
    u.verification_exempt = True
    db.commit()
    admin_login(client, db, "capo")


def forgot(c, email, captcha="ok"):
    pre = get_pre(c, accounts.FORGOT_PATH)
    return c.post(accounts.FORGOT_PATH, data={"email": email, "pre": pre, "cf-turnstile-response": captcha})


def test_password_reset_flow(client, db, outbox):
    make_user(db, "mario", admin=False, totp=False, pw=USER_PW)
    tok_client = login(client).json()["access_token"]
    with anon() as c:
        assert forgot(c, "mario@example.com", captcha="bad").status_code == 400
        assert not outbox
        r = forgot(c, "MARIO@example.com")
        assert r.status_code == 200 and "If that address belongs" in r.text
        to, subject, body = outbox[-1]
        assert to == "mario@example.com" and "reset your password" in subject and "If it wasn't you" in body
        tok = link_token(body, accounts.RESET_PATH)
        page = c.get(accounts.RESET_PATH)
        assert tok not in page.text
        pre = re.search(r'name="pre" value="([^"]+)"', page.text).group(1)
        data = {"token": tok, "pre": pre, "cf-turnstile-response": "ok"}
        # captcha required here too
        assert c.post(accounts.RESET_PATH, data={**data, "cf-turnstile-response": "no", "password": "una nuova password lunga",
                                                 "password2": "una nuova password lunga"}).status_code == 400
        # weak password: error, but the link stays valid (and goes back into the form)
        r = c.post(accounts.RESET_PATH, data={**data, "pre": get_pre(c, accounts.RESET_PATH), "password": "corta", "password2": "corta"})
        assert r.status_code == 400 and f'value="{tok}"' in r.text
        new = "una nuova password lunga"
        r = c.post(accounts.RESET_PATH, data={**data, "pre": get_pre(c, accounts.RESET_PATH), "password": new, "password2": new})
        assert r.status_code == 200 and "Password changed" in r.text
        # single use
        r = c.post(accounts.RESET_PATH, data={**data, "pre": get_pre(c, accounts.RESET_PATH), "password": new + "2", "password2": new + "2"})
        assert r.status_code == 400
    assert "changed" in outbox[-1][1]
    db.expire_all()
    assert db.query(ClientToken).filter_by(revoked=False).count() == 0      # sessions closed
    assert login(client, pw=USER_PW).json().get("error")
    assert "access_token" in login(client, pw=new).json()
    assert tok_client


def test_reset_no_enumeration_and_limits(client, db, outbox):
    make_user(db, "mario", admin=False, totp=False)
    make_user(db, "luigi", admin=False, totp=False, verified=False)
    with anon() as c:
        a = forgot(c, "nessuno@example.com")
        b = forgot(c, "mario@example.com")
        d = forgot(c, "luigi@example.com")                 # email not verified: no email
        assert a.status_code == b.status_code == d.status_code == 200
        strip = lambda t: re.sub(r'value="[^"]+"', "", t)  # noqa: E731
        assert strip(a.text) == strip(b.text) == strip(d.text)
        assert [m[0] for m in outbox] == ["mario@example.com"]
        for _ in range(5):
            forgot(c, "mario@example.com")
    assert len(outbox) == accounts.MAX_MAILS_PER_HOUR["reset"]        # at most 3 per hour per user


def test_expired_and_wrong_purpose_tokens(client, db, outbox):
    make_user(db, "mario", admin=False, totp=False)
    with anon() as c:
        forgot(c, "mario@example.com")
    tok = link_token(outbox[-1][2], accounts.RESET_PATH)
    assert accounts.valid_token(db, tok, "verify") is None
    t = accounts.valid_token(db, tok, "reset")
    t.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert accounts.valid_token(db, tok, "reset") is None


def test_new_reset_link_invalidates_old(client, db, outbox):
    make_user(db, "mario", admin=False, totp=False)
    with anon() as c:
        forgot(c, "mario@example.com")
        forgot(c, "mario@example.com")
    old, new = (link_token(m[2], accounts.RESET_PATH) for m in outbox[-2:])
    assert accounts.valid_token(db, old, "reset") is None and accounts.valid_token(db, new, "reset")


def test_reset_kills_admin_sessions(client, db, outbox):
    make_user(db)
    admin_login(client, db)
    assert db.query(AdminSession).count() == 1
    with anon() as c:
        forgot(c, "admin@example.com")
        tok = link_token(outbox[-1][2], accounts.RESET_PATH)
        new = "un'altra password lunga"
        c.post(accounts.RESET_PATH, data={"token": tok, "pre": get_pre(c, accounts.RESET_PATH), "cf-turnstile-response": "ok",
                                          "password": new, "password2": new})
    db.expire_all()
    assert db.query(AdminSession).count() == 0
    assert client.get("/admin/", follow_redirects=False).headers["location"] == "/admin/login"


def test_forgot_without_mail_configured(client, db):
    with anon() as c:
        assert "isn&#39;t turned on" in c.get(accounts.FORGOT_PATH).text


def test_mailer_rejects_header_injection_and_plaintext(monkeypatch):
    config.apply_overrides(MAIL)
    with pytest.raises(mailer.MailError):
        mailer.build("a@example.com\r\nBcc: x@evil.example", "x", "y")
    with pytest.raises(mailer.MailError):
        mailer.build("a@example.com", "x\r\nBcc: x@evil.example", "y")
    msg = mailer.build("A@Example.com", "Oggetto", "testo")
    assert msg["To"] == "a@example.com" and msg["Auto-Submitted"] == "auto-generated"

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def ehlo(self): pass
        def has_extn(self, name): return False
        def quit(self): pass
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)
    with pytest.raises(mailer.MailError, match="STARTTLS"):
        mailer.send("a@example.com", "x", "y")


def test_security_headers(client):
    r = client.get(accounts.FORGOT_PATH)
    assert "Content-Security-Policy" in r.headers and r.headers["Cache-Control"] == "no-store"
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_smtp_settings_secret_never_shown(client, db):
    make_user(db)
    admin_login(client, db)
    from app import settings_store
    form = {f.name: str(getattr(config.base_settings(), f.name)) for f in settings_store.FIELDS}
    csrf = get_csrf(client.get("/admin/settings").text)
    r = client.post("/admin/settings", data={**form, "smtp_host": "smtp.example.com", "smtp_password": "segretissima",
                                             "smtp_from": "RustFox <noreply@example.com>", "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303
    assert config.get_settings().smtp_password == "segretissima" and config.get_settings().mail_configured
    assert "segretissima" not in client.get("/admin/settings").text
    # empty = unchanged
    client.post("/admin/settings", data={**form, "smtp_host": "smtp.example.com", "smtp_from": "noreply@example.com",
                                         "smtp_password": "", "csrf": csrf})
    assert config.get_settings().smtp_password == "segretissima"
    r = client.post("/admin/settings", data={**form, "smtp_from": "x\r\nBcc: a@b.it", "csrf": csrf})
    assert r.status_code == 400


def test_failed_captchas_dont_use_up_the_reset_limit(client, db, outbox):
    """A Turnstile outage must not leave an address unable to ask for a reset once it is back."""
    from app.account_public import MAX_RESET_REQUESTS_PER_IP_HOUR
    make_user(db, "mario", admin=False, totp=False)
    with anon() as c:
        for _ in range(MAX_RESET_REQUESTS_PER_IP_HOUR + 2):
            assert forgot(c, "mario@example.com", captcha="bad").status_code == 400
        forgot(c, "mario@example.com")
    assert [m[0] for m in outbox] == ["mario@example.com"]
