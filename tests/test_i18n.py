import base64
import importlib.util
import json
import os
import stat
import string
from email import message_from_bytes
from email.header import decode_header, make_header
from pathlib import Path

import httpx
import pytest

from app import accounts, client_config, config, i18n, mailer
from app.models import User
from conftest import USER_PW, admin_login, get_csrf, make_user

ROOT = Path(__file__).resolve().parent.parent


def _extractor():
    spec = importlib.util.spec_from_file_location("i18n_extract", ROOT / "scripts" / "i18n-extract.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fields(s):
    return sorted({f for _, f, _, _ in string.Formatter().parse(s) if f})


@pytest.mark.parametrize("code", [c for c in i18n.LANGUAGES if c != "en"])
def test_catalogs_are_complete_and_keep_placeholders(code):
    keys = _extractor().all_keys()
    cat = json.loads((ROOT / "app" / "locales" / f"{code}.json").read_text(encoding="utf-8"))
    missing = [k for k in keys if not cat.get(k)]
    assert not missing, f"{code}: {len(missing)} missing, e.g. {missing[:3]}"
    wrong = [k for k in keys if _fields(k) != _fields(cat[k])]
    assert not wrong, f"{code}: placeholders differ in {wrong[:3]}"


def test_language_switch_sets_cookie_and_rejects_open_redirect(client):
    r = client.get("/lang/it?next=/admin/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/login"
    assert "lang=it" in r.headers["set-cookie"]
    page = client.get("/admin/login").text
    assert '<html lang="it">' in page and "Accedi" in page
    for evil in ("//evil.example/", "https://evil.example/", "/\\evil.example", "javascript:alert(1)"):
        r = client.get("/lang/fr", params={"next": evil}, follow_redirects=False)
        assert r.headers["location"] == "/admin/"
    r = client.get("/lang/xx?next=/admin/login", follow_redirects=False)
    assert "set-cookie" not in r.headers


def test_site_default_language_from_settings(client):
    config.apply_overrides({"default_language": "es"})
    assert '<html lang="es">' in client.get("/admin/login").text
    client.cookies.set("lang", "fr")
    assert '<html lang="fr">' in client.get("/admin/login").text


def test_user_language_wins_and_is_saved(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/account").text)
    r = client.post("/admin/account/language", data={"language": "it", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.query(User).filter_by(username="admin").one().language == "it"
    client.cookies.set("lang", "fr")            # the account's choice beats the browser cookie
    page = client.get("/admin/account").text
    assert '<html lang="it">' in page
    client.get("/lang/es?next=/admin/", follow_redirects=False)
    db.expire_all()
    assert db.query(User).filter_by(username="admin").one().language == "es"


def test_admin_creates_user_with_language_and_mail_is_in_that_language(client, db, monkeypatch):
    sent = []
    config.apply_overrides({"smtp_host": "smtp.example.com", "smtp_from": "RustFox <noreply@example.com>"})
    monkeypatch.setattr(mailer, "send", lambda to, subject, body, lang="en": sent.append((to, subject, body, lang)))
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/users/new").text)
    r = client.post("/admin/users/new", data={"username": "jean", "password": USER_PW, "email": "jean@example.com",
                                              "language": "fr", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    to, subject, body, lang = sent[-1]
    assert to == "jean@example.com" and lang == "fr"
    assert subject == i18n.gettext("fr", "Please confirm your email address") != "Please confirm your email address"
    assert "#t=" in body
    # a language that isn't in the list is refused, and nobody is created
    csrf = get_csrf(client.get("/admin/users/new").text)
    r = client.post("/admin/users/new", data={"username": "zed", "password": USER_PW, "email": "zed@example.com",
                                              "language": "xx", "csrf": csrf})
    assert r.status_code == 400
    db.expire_all()
    assert db.query(User).filter_by(username="zed").count() == 0


def test_old_italian_paths_redirect(client):
    for old, new in (("/accesso/verifica-email", accounts.VERIFY_PATH), ("/accesso/reimposta-password", accounts.RESET_PATH),
                     ("/accesso/password-dimenticata", accounts.FORGOT_PATH), ("/scarica", "/download")):
        r = client.get(old, follow_redirects=False)
        assert r.status_code == 301 and r.headers["location"] == new


def test_errors_are_translated(client, db):
    make_user(db)
    u = db.query(User).filter_by(username="admin").one()
    u.language = "it"
    db.commit()
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/account").text)
    r = client.post("/admin/account/password", data={"current": "wrong", "password": "x" * 20, "code": "000000",
                                                     "csrf": csrf})
    assert r.status_code == 400
    assert i18n.gettext("it", "The current password or the 2FA code is wrong.").replace("'", "&#39;") in r.text


def test_installer_texts_are_powershell_safe():
    config.apply_overrides({"default_language": "it"})
    ps1 = client_config.windows_ps1()
    assert "__T_" not in ps1
    # every translated message sits in a single-quoted string with ' doubled
    for line in ps1.splitlines():
        if "Write-Host '" in line and line.strip().endswith("'"):
            inner = line.strip()[len("Write-Host '"):-1]
            assert "'" not in inner.replace("''", "")
    assert client_config._ps_quote("l'ID\r\n") == "l''ID"


# ---------------------------------------------------------------- outgoing mail options

def test_plain_smtp_only_for_local_servers():
    assert mailer.plain_smtp_allowed("127.0.0.1")
    assert mailer.plain_smtp_allowed("192.168.1.10:25")
    assert mailer.plain_smtp_allowed("localhost")
    assert not mailer.plain_smtp_allowed("8.8.8.8")
    assert not mailer.plain_smtp_allowed("")


def test_settings_refuse_plain_smtp_to_external_server(client, db):
    make_user(db)
    admin_login(client, db)
    from app import settings_store
    form = {f.name: str(getattr(config.base_settings(), f.name)) for f in settings_store.FIELDS}
    csrf = get_csrf(client.get("/admin/settings").text)
    r = client.post("/admin/settings", data={**form, "smtp_host": "8.8.8.8", "smtp_security": "none",
                                             "smtp_from": "RustFox <noreply@example.com>", "csrf": csrf})
    assert r.status_code == 400 and config.get_settings().smtp_security == "starttls"
    r = client.post("/admin/settings", data={**form, "smtp_host": "127.0.0.1", "smtp_port": "25", "smtp_security": "none",
                                             "smtp_from": "RustFox <noreply@example.com>", "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303 and config.get_settings().smtp_security == "none"


def test_plain_smtp_sends_without_starttls(monkeypatch):
    config.apply_overrides({"smtp_host": "127.0.0.1", "smtp_port": 25, "smtp_security": "none",
                            "smtp_from": "RustFox <noreply@example.com>"})
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout): calls.append((host, port))
        def ehlo(self): pass
        def starttls(self, **k): raise AssertionError("no STARTTLS expected")
        def send_message(self, msg): calls.append(msg["To"])
        def __enter__(self): return self
        def __exit__(self, *a): pass
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)
    mailer.send("a@example.com", "x", "y")
    assert calls == [("127.0.0.1", 25), "a@example.com"]


TOKEN = {"token": "ya29.old", "refresh_token": "1//refresh-secret", "client_id": "cid.apps.googleusercontent.com",
         "client_secret": "GOCSPX-secret", "scopes": [mailer.GMAIL_SCOPE], "token_uri": "https://oauth2.googleapis.com/token"}


def test_gmail_token_validation():
    assert mailer.gmail_token_problem(json.dumps(TOKEN).encode()) is None
    assert mailer.gmail_token_problem(b"not json")
    assert mailer.gmail_token_problem(json.dumps({**TOKEN, "refresh_token": ""}).encode())
    assert mailer.gmail_token_problem(json.dumps({**TOKEN, "scopes": ["https://mail.google.com/"]}).encode())
    assert mailer.gmail_token_problem(b"{" + b" " * 20000 + b"}")


def test_gmail_upload_and_send(client, db, monkeypatch, tmp_path):
    path = tmp_path / "gmail" / "token.json"
    config.apply_overrides({"gmail_token_file": str(path)})
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/settings").text)
    r = client.post("/admin/settings/gmail-token", data={"csrf": csrf},
                    files={"token": ("token.json", b"garbage", "application/json")})
    assert r.status_code == 400 and not path.exists()
    r = client.post("/admin/settings/gmail-token", data={"csrf": csrf},
                    files={"token": ("token.json", json.dumps(TOKEN).encode(), "application/json")},
                    follow_redirects=False)
    assert r.status_code == 303 and path.exists()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    page = client.get("/admin/settings").text
    assert "refresh-secret" not in page and "GOCSPX" not in page

    config.apply_overrides({"gmail_token_file": str(path), "mail_transport": "gmail",
                            "smtp_from": "RustFox <me@gmail.com>"})
    assert config.get_settings().mail_configured
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        if request.url == mailer.GOOGLE_TOKEN_URL:
            assert b"refresh_token=1%2F%2Frefresh-secret" in request.content
            return httpx.Response(200, json={"access_token": "ya29.new", "expires_in": 3600})
        assert request.headers["authorization"] == "Bearer ya29.new"
        raw = base64.urlsafe_b64decode(json.loads(request.content)["raw"])
        msg = message_from_bytes(raw)
        assert msg["To"] == "a@example.com" and str(make_header(decode_header(msg["Subject"]))) == "Ciao è"
        return httpx.Response(200, json={"id": "1"})
    real = httpx.Client
    monkeypatch.setattr(mailer.httpx, "Client", lambda **k: real(transport=httpx.MockTransport(handler)))
    mailer._gmail_cache.clear()
    mailer.send("a@example.com", "Ciao è", "corpo", "it")
    mailer.send("a@example.com", "Ciao è", "corpo", "it")   # access token reused from memory
    assert [str(r.url) for r in seen].count(mailer.GOOGLE_TOKEN_URL) == 1

    csrf = get_csrf(client.get("/admin/settings").text)
    client.post("/admin/settings/gmail-token/delete", data={"csrf": csrf})
    assert not path.exists() and not config.get_settings().mail_configured


def test_gmail_refused_token_is_a_mail_error(monkeypatch, tmp_path):
    path = tmp_path / "token.json"
    path.write_text(json.dumps(TOKEN))
    config.apply_overrides({"gmail_token_file": str(path), "mail_transport": "gmail", "smtp_from": "me@gmail.com"})
    real = httpx.Client
    monkeypatch.setattr(mailer.httpx, "Client",
                        lambda **k: real(transport=httpx.MockTransport(lambda r: httpx.Response(400, json={"error": "invalid_grant"}))))
    mailer._gmail_cache.clear()
    with pytest.raises(mailer.MailError, match="HTTP 400"):
        mailer.send("a@example.com", "x", "y")


# ---------------------------------------------------------------- "Send test email" button

def _mail_form(client):
    from app import settings_store
    form = {f.name: str(getattr(config.get_settings(), f.name)) for f in settings_store.FIELDS
            if f.kind != "secret"}
    return form, get_csrf(client.get("/admin/settings").text)


def test_mail_test_uses_unsaved_form_values(client, db, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda to, subject, body, lang="en", s=None: sent.append((to, s)))
    make_user(db)
    u = db.query(User).filter_by(username="admin").one()
    u.email = "boss@example.com"
    db.commit()
    admin_login(client, db)
    page = client.get("/admin/settings").text
    assert 'formaction="/admin/settings/mail-test"' in page
    form, csrf = _mail_form(client)
    r = client.post("/admin/settings/mail-test", data={**form, "smtp_host": "smtp.example.com", "smtp_port": "465",
                                                        "smtp_security": "ssl", "smtp_user": "me",
                                                        "smtp_password": "typed-pw",
                                                        "smtp_from": "RustFox <noreply@example.com>", "csrf": csrf})
    assert r.status_code == 200
    to, s = sent[-1]
    assert to == "boss@example.com"
    assert (s.smtp_host, s.smtp_port, s.smtp_security, s.smtp_password) == ("smtp.example.com", 465, "ssl", "typed-pw")
    # nothing was saved, but the form still shows what was typed (never the password)
    assert config.get_settings().smtp_host == ""
    assert 'value="smtp.example.com"' in r.text and "typed-pw" not in r.text
    assert "boss@example.com" in r.text


def test_mail_test_keeps_saved_password_and_rejects_bad_values(client, db, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda to, subject, body, lang="en", s=None: sent.append(s))
    config.apply_overrides({"smtp_password": "saved-pw"})
    make_user(db)
    u = db.query(User).filter_by(username="admin").one()
    u.email = "boss@example.com"
    db.commit()
    admin_login(client, db)
    form, csrf = _mail_form(client)
    good = {**form, "smtp_host": "smtp.example.com", "smtp_from": "noreply@example.com", "smtp_password": "",
            "csrf": csrf}
    assert client.post("/admin/settings/mail-test", data=good).status_code == 200
    assert sent[-1].smtp_password == "saved-pw"
    for bad in ({"smtp_port": "0"}, {"smtp_host": "8.8.8.8", "smtp_security": "none"}, {"smtp_host": ""}):
        r = client.post("/admin/settings/mail-test", data={**good, **bad})
        assert r.status_code == 400
    assert len(sent) == 1


def test_mail_test_reports_send_errors(client, db, monkeypatch):
    def boom(*a, **k):
        raise mailer.MailError("sending failed: SMTPAuthenticationError")
    monkeypatch.setattr(mailer, "send", boom)
    make_user(db)
    u = db.query(User).filter_by(username="admin").one()
    u.email = "boss@example.com"
    db.commit()
    admin_login(client, db)
    form, csrf = _mail_form(client)
    r = client.post("/admin/settings/mail-test", data={**form, "smtp_host": "smtp.example.com",
                                                        "smtp_from": "noreply@example.com", "csrf": csrf})
    assert r.status_code == 400 and "SMTPAuthenticationError" in r.text


def test_header_menus_and_footer(client, db):
    from app.version import __version__
    page = client.get("/admin/login").text
    assert "https://github.com/RedFoxy/RustFox-AdminCP" in page and "https://redfoxy.it" in page
    assert __version__ not in page                      # version only for administrators
    assert page.count('src="/static/flags/') == 1 + len(i18n.LANGUAGES)   # current flag + one per language
    make_user(db)
    admin_login(client, db)
    page = client.get("/admin/settings").text
    assert __version__ in page and '<script src="/static/menu.js"' in page
    assert '<summary class="active">' in page           # "System" group highlighted on the Settings page


def test_connection_status_and_access_translated_everywhere(client, db):
    from app.models import AuditConn, Device
    make_user(db)
    u = db.query(User).filter_by(username="admin").one()
    u.language = "it"
    dev = Device(rd_id="111222333", hostname="pc-uno")
    db.add_all([dev, AuditConn(rd_id="111222333", action="closed", auth="permanent password + TOTP",
                               peer_id="444555666")])
    db.commit()
    admin_login(client, db)
    for path in ("/admin/", f"/admin/devices/{dev.id}", "/admin/audit/conn"):
        page = client.get(path).text
        assert ">chiusa<" in page, path
        if path != "/admin/":
            assert "password permanente + TOTP" in page, path
