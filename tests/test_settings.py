from app import client_config, config, settings_store, turnstile
from app.config import get_settings
from app.models import AdminLog, Setting
from conftest import admin_login, get_csrf, make_user

FORM = {f.name: str(getattr(config.base_settings(), f.name)) for f in settings_store.FIELDS}


def page_csrf(client):
    r = client.get("/admin/settings")
    assert r.status_code == 200
    return get_csrf(r.text)


def test_save_and_reset_settings(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = page_csrf(client)
    r = client.post("/admin/settings", data={**FORM, "id_server": "id.example.org:21116", "lockout_minutes": "30",
                                             "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    s = get_settings()
    assert s.id_server == "id.example.org:21116" and s.lockout_minutes == 30
    assert client_config.decode(client_config.config_string())["host"] == "id.example.org:21116"
    keys = {r.key for r in db.query(Setting)}
    assert keys == {"cfg.id_server", "cfg.lockout_minutes"}      # only what differs from .env
    assert "id_server, lockout_minutes" in db.query(AdminLog).filter_by(action="settings_edit").one().detail
    page = client.get("/admin/settings").text
    assert "changed" in page and 'value="id.example.org:21116"' in page
    client.post("/admin/settings", data={**FORM, "id_server": "id.example.org:21116", "lockout_minutes": "30",
                                         "reset": ["id_server"], "csrf": csrf})
    assert get_settings().id_server == config.base_settings().id_server and get_settings().lockout_minutes == 30


def test_invalid_settings_rejected(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = page_csrf(client)
    for bad in ({"admin_idle_minutes": "1"}, {"id_server": "bad host!"}, {"client_token_days": "x"},
                {"admin_idle_minutes": "240", "admin_max_hours": "1"}, {"totp_issuer": ""}):
        r = client.post("/admin/settings", data={**FORM, **bad, "csrf": csrf})
        assert r.status_code == 400, bad
    db.expire_all()
    assert db.query(Setting).count() == 0 and get_settings() == config.base_settings()


def test_settings_admin_only(client, db):
    make_user(db, "mario", admin=False)
    admin_login(client, db, "mario")
    r = client.get("/admin/settings", follow_redirects=False)
    assert r.headers["location"] == "/admin/?m=forbidden"
    csrf = get_csrf(client.get("/admin/").text)
    assert client.post("/admin/settings", data={**FORM, "lockout_minutes": "1", "csrf": csrf}).status_code == 403
    assert client.post("/admin/settings/turnstile/reset", data={"csrf": csrf}).status_code == 403
    assert db.query(Setting).count() == 0


def test_setting_takes_effect_on_lockout(client, db):
    from app.security import register_failure, user_locked
    make_user(db)
    admin_login(client, db)
    client.post("/admin/settings", data={**FORM, "max_fail_per_user": "3", "csrf": page_csrf(client)})
    u = make_user(db, "mario", admin=False)
    for _ in range(3):
        register_failure(u)
    assert user_locked(u)


def test_turnstile_keys_two_step(client, db, monkeypatch):
    make_user(db)
    admin_login(client, db)
    csrf = page_csrf(client)
    site, secret = "0x4AAAAAAAnewSiteKey", "0x4AAAAAAAnewSecretKey_abcdef"

    async def bad_secret(_s):
        return "Cloudflare non riconosce questa Secret Key."
    monkeypatch.setattr(turnstile, "secret_problem", bad_secret)
    r = client.post("/admin/settings/turnstile", data={"site_key": site, "secret_key": secret, "csrf": csrf})
    assert r.status_code == 400 and settings_store.pending_turnstile(db) is None
    assert client.post("/admin/settings/turnstile", data={"site_key": "1x00000000000000000000AA",
                                                          "secret_key": secret, "csrf": csrf}).status_code == 400

    async def ok_secret(_s):
        return None
    monkeypatch.setattr(turnstile, "secret_problem", ok_secret)
    client.post("/admin/settings/turnstile", data={"site_key": site, "secret_key": secret, "csrf": csrf})
    page = client.get("/admin/settings").text
    assert f'data-sitekey="{site}"' in page and secret not in page
    assert get_settings().turnstile_site_key != site            # not active yet
    seen = {}

    async def verify(token, ip, action="admin_login", secret=None):
        seen.update(action=action, secret=secret)
        return token == "ok"
    monkeypatch.setattr(turnstile, "verify", verify)
    assert client.post("/admin/settings/turnstile/confirm", data={"cf-turnstile-response": "no", "csrf": csrf}).status_code == 400
    assert get_settings().turnstile_site_key != site
    client.post("/admin/settings/turnstile/confirm", data={"cf-turnstile-response": "ok", "csrf": csrf})
    assert seen == {"action": "settings", "secret": secret}
    s = get_settings()
    assert s.turnstile_site_key == site and s.turnstile_secret_key == secret and not s.turnstile_is_test
    assert secret not in client.get("/admin/settings").text and secret not in "".join(l.detail for l in db.query(AdminLog))
    client.post("/admin/settings/turnstile/reset", data={"csrf": csrf})
    assert get_settings().turnstile_site_key == config.base_settings().turnstile_site_key


def test_cli_reset_settings(client, db, capsys):
    from app.cli import main
    db.add_all([Setting(key="cfg.lockout_minutes", value="99"), Setting(key="pending.turnstile_site_key", value="x"),
                Setting(key="download_otp_gen", value="3")])
    db.commit()
    settings_store.load(db)
    assert get_settings().lockout_minutes == 99
    assert main(["reset-settings"]) == 0
    db.expire_all()
    from app.db import CONN_MIGRATED, IP_SETTINGS_MIGRATED, MULTI_GROUP_MIGRATED, NOTIFY_ALL_MIGRATED
    migrated = {CONN_MIGRATED, MULTI_GROUP_MIGRATED, NOTIFY_ALL_MIGRATED, IP_SETTINGS_MIGRATED}
    assert {s.key for s in db.query(Setting)} - migrated == {"download_otp_gen"}   # only cfg.* and pending.* go
    settings_store.load(db)
    assert get_settings().lockout_minutes == config.base_settings().lockout_minutes
