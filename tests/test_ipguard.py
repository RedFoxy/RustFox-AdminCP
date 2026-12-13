"""Built-in protection: failed attempts counted in memory, bans with recidive, whitelist and blacklist."""
import json
import sqlite3
from datetime import timedelta

import pytest

from app import config, ipguard, security
from app import db as app_db
from app.client_config import DOWNLOAD_PATH
from app.db import utcnow
from app.models import AdminLog, IpBan, IpListEntry, LoginAttempt, NotifyOutbox, NotifyRule, Setting
from conftest import USER_PW, admin_login, get_csrf, make_user, post_login


def _fails(db, ip, n, reason="client"):
    for _ in range(n):
        ipguard.fail(db, ip, reason)
    db.commit()


def _rule(db, event):
    db.add(NotifyRule(event=event, group_id=None, email=True))
    db.commit()


def _outbox(db, event):
    db.expire_all()
    return db.query(NotifyOutbox).filter_by(event=event).all()


def _admin(client, db, ip=None):
    if ip:
        client.headers["X-Real-IP"] = ip
    make_user(db, "admin")
    admin_login(client, db, "admin")
    return get_csrf(client.get("/admin/blocked-ips").text)


def test_ten_failures_ban_and_block_everything(client, db):
    make_user(db, "admin")
    make_user(db, "tec", USER_PW, admin=False, totp=False)
    bad = {"X-Real-IP": "198.51.100.7"}
    for _ in range(10):
        r = client.post("/api/login", json={"username": "tec", "password": "wrong password"}, headers=bad)
        assert r.status_code == 400 and "error" in r.json()
    [ban] = db.query(IpBan).all()
    assert (ban.ip_key, ban.level, ban.attempts, ban.reasons) == ("198.51.100.7", "short", 10, "client")
    assert ban.until - ban.created_at == timedelta(minutes=60)
    rows = db.query(LoginAttempt).count()
    r = client.post("/api/login", json={"username": "tec", "password": USER_PW}, headers=bad)
    assert r.status_code == 403 and "error" in r.json()
    r = client.get("/admin/login", headers=bad)
    assert r.status_code == 403 and "text/html" in r.headers["content-type"]
    assert "<script" not in r.text and "blocked" in r.text
    assert client.get(DOWNLOAD_PATH, headers=bad).status_code == 403
    db.expire_all()
    assert db.query(LoginAttempt).count() == rows   # refused requests never reach the database
    assert client.get("/admin/login", headers={"X-Real-IP": "198.51.100.8"}).status_code == 200
    assert client.get("/admin/login").status_code == 200


def test_recidive_gives_long_ban(db):
    for i in range(3):
        _fails(db, "203.0.113.9", 10)
        bans = db.query(IpBan).order_by(IpBan.id).all()
        assert len(bans) == i + 1
        if i < 2:
            assert bans[-1].level == "short"
            ipguard.unban(db, bans[-1].id)
            db.commit()
    assert bans[-1].level == "long" and bans[-1].until - bans[-1].created_at == timedelta(days=7)
    assert ipguard.check("203.0.113.9").until == bans[-1].until


def test_manual_bans_and_old_bans_dont_count_for_recidive(db, monkeypatch):
    admin = make_user(db, "admin")
    ipguard.ban(db, "203.0.113.9", 5, admin)
    old = IpBan(ip_key="203.0.113.9", network="203.0.113.9", level="short", reasons="client", attempts=10,
                created_at=utcnow() - timedelta(hours=30), until=utcnow() - timedelta(hours=29))
    db.add(old)
    db.commit()
    [manual] = db.query(IpBan).filter_by(level="manual").all()
    ipguard.unban(db, manual.id)
    db.commit()
    _fails(db, "203.0.113.9", 10)
    [b] = db.query(IpBan).filter(IpBan.level != "manual", IpBan.id != old.id).all()
    assert b.level == "short"


def test_recidive_off_with_zero(db):
    config.apply_overrides({"ip_recidive_bans": 0})
    for _ in range(4):
        _fails(db, "203.0.113.9", 10)
        b = db.query(IpBan).order_by(IpBan.id.desc()).first()
        assert b.level == "short"
        ipguard.unban(db, b.id)
        db.commit()


def test_whitelist_never_counted_and_beats_blacklist_overlap_refused(db):
    admin = make_user(db, "admin")
    assert ipguard.add_entry(db, "allow", "198.51.100.0/24", "office", admin) is None
    db.commit()
    _fails(db, "198.51.100.7", 30)
    assert db.query(IpBan).count() == 0 and ipguard.check("198.51.100.7") is None
    err = ipguard.add_entry(db, "deny", "198.51.100.128/25", "", admin)
    assert err and "198.51.100.0/24" in str(err)
    assert ipguard.add_entry(db, "deny", "203.0.113.0/24", "", admin) is None
    db.commit()
    assert ipguard.check("203.0.113.9").reason == "deny" and ipguard.check("203.0.113.9").until is None
    err = ipguard.add_entry(db, "allow", "203.0.113.9", "", admin)
    assert err and "203.0.113.0/24" in str(err)
    assert ipguard.add_entry(db, "deny", "203.0.113.5/24", "", admin)   # same network, already listed
    ipguard.ban(db, "198.51.100.0/24", 60, admin)   # a ban never beats the whitelist
    db.commit()
    assert ipguard.check("198.51.100.7") is None
    assert {(e.kind, e.network) for e in db.query(IpListEntry)} == {("allow", "198.51.100.0/24"),
                                                                     ("deny", "203.0.113.0/24")}


def test_parse_network_normalizes():
    assert str(ipguard.parse_network(" 192.168.1.5/16 ")) == "192.168.0.0/16"
    assert ipguard.parse_network("2001:db8::1/48") == ipguard.parse_network("2001:db8::/48")
    assert ipguard.parse_network("::ffff:203.0.113.7") == ipguard.parse_network("203.0.113.7")
    for bad in ("", "not an ip", "1.2.3.4/33", "1.2.3.4/24\x00", "1.2.3.4 5", "x" * 200):
        assert ipguard.parse_network(bad) is None


def test_blacklist_blocks_until_removed(client, db):
    csrf = _admin(client, db)
    r = client.post("/admin/blocked-ips/deny", data={"csrf": csrf, "network": "203.0.113.0/24", "note": "spam"},
                    follow_redirects=False)
    assert r.status_code == 303
    bad = {"X-Real-IP": "203.0.113.5"}
    assert client.get("/admin/login", headers=bad).status_code == 403
    r = client.post("/api/currentUser", headers=bad)
    assert r.status_code == 403 and r.json()["error"]
    [e] = db.query(IpListEntry).all()
    assert db.query(AdminLog).filter_by(action="ip_deny_add").count() == 1
    assert "203.0.113.0/24" in client.get("/admin/blocked-ips").text
    r = client.post("/admin/blocked-ips/entry/delete", data={"csrf": csrf, "entry_id": str(e.id)},
                    follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/admin/login", headers=bad).status_code == 200
    assert db.query(AdminLog).filter_by(action="ip_deny_remove").count() == 1


def test_unban_closes_ban_and_resets_counter(client, db):
    csrf = _admin(client, db)
    _fails(db, "1.2.3.4", 10)
    [ban] = db.query(IpBan).all()
    assert client.get("/admin/login", headers={"X-Real-IP": "1.2.3.4"}).status_code == 403
    page = client.get("/admin/blocked-ips").text
    assert "1.2.3.4" in page
    r = client.post("/admin/blocked-ips/unban", data={"csrf": csrf, "ban_id": str(ban.id)}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    [ban] = db.query(IpBan).all()
    assert ban.closed_at is not None
    assert db.query(AdminLog).filter_by(action="ip_unblock").count() == 1
    assert ipguard.check("1.2.3.4") is None
    _fails(db, "1.2.3.4", 9)
    assert db.query(IpBan).count() == 1   # the counter started from zero
    _fails(db, "1.2.3.4", 1)
    assert db.query(IpBan).count() == 2
    for bad in ("", "abc", "999999"):
        assert client.post("/admin/blocked-ips/unban", data={"csrf": csrf, "ban_id": bad}).status_code == 400


def test_whitelist_from_a_ban_row_lifts_it(client, db):
    csrf = _admin(client, db)
    _fails(db, "1.2.3.4", 10)
    [ban] = db.query(IpBan).all()
    r = client.post("/admin/blocked-ips/allow", data={"csrf": csrf, "network": "1.2.3.4", "ban_id": str(ban.id)},
                    follow_redirects=False)
    assert r.status_code == 303
    assert ipguard.check("1.2.3.4") is None
    assert db.query(AdminLog).filter_by(action="ip_allow_add").count() == 1


def test_manual_ban_from_the_page(client, db):
    csrf = _admin(client, db)
    r = client.post("/admin/blocked-ips/ban", data={"csrf": csrf, "network": "192.0.2.0/24", "minutes": "30"},
                    follow_redirects=False)
    assert r.status_code == 303
    [b] = db.query(IpBan).all()
    assert (b.level, b.network) == ("manual", "192.0.2.0/24")
    assert ipguard.check("192.0.2.77") is not None
    assert db.query(AdminLog).filter_by(action="ip_ban").count() == 1
    for bad in ({"network": "nope", "minutes": "30"}, {"network": "192.0.3.0/24", "minutes": "0"},
                {"network": "192.0.3.0/24", "minutes": "x"}):
        assert client.post("/admin/blocked-ips/ban", data={"csrf": csrf, **bad}).status_code == 400
    assert db.query(IpBan).count() == 1


def test_admin_cannot_ban_or_deny_own_address(client, db):
    csrf = _admin(client, db, ip="203.0.113.5")
    r = client.post("/admin/blocked-ips/ban", data={"csrf": csrf, "network": "203.0.113.0/24", "minutes": "60"})
    assert r.status_code == 400 and "your own address" in r.text
    r = client.post("/admin/blocked-ips/deny", data={"csrf": csrf, "network": "203.0.113.5"})
    assert r.status_code == 400 and "your own address" in r.text
    db.expire_all()
    assert db.query(IpBan).count() == 0 and db.query(IpListEntry).count() == 0
    assert client.get("/admin/blocked-ips").status_code == 200


def test_reasons_toggle(db):
    _fails(db, "192.0.2.1", 30, "unknown_token")
    assert db.query(IpBan).count() == 0
    config.apply_overrides({"ip_count_unknown_token": "1"})
    _fails(db, "192.0.2.1", 10, "unknown_token")
    assert db.query(IpBan).count() == 1
    config.apply_overrides({"ip_count_client": "0"})
    _fails(db, "192.0.2.2", 30, "client")
    assert db.query(IpBan).count() == 1


def test_wrong_password_on_unverified_email_never_counts(db):
    for _ in range(30):
        security.record_attempt(db, "client", "tec", "192.0.2.3", False, "email_unverified")
    db.commit()
    assert db.query(IpBan).count() == 0


def test_captcha_failures_never_count(client, db):
    # a Cloudflare outage or keys for the wrong hostname must not ban the administrators (R23)
    for source in ("admin", "reset", "download"):
        for _ in range(30):
            security.record_attempt(db, source, "", "192.0.2.4", False, "captcha")
    db.commit()
    assert db.query(IpBan).count() == 0
    assert db.query(LoginAttempt).filter_by(reason="captcha").count() == 90   # still in the history
    make_user(db, "admin")
    client.headers["X-Real-IP"] = "192.0.2.5"
    for _ in range(12):
        assert post_login(client, "admin", "x", captcha="bad").status_code == 400
    db.expire_all()
    assert db.query(LoginAttempt).filter_by(reason="captcha", ip="192.0.2.5").count() == 12
    assert db.query(IpBan).count() == 0
    assert post_login(client).status_code == 303   # the administrator can still sign in


PLAUSIBLE = ("A" * 43, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "abcdefgh12345678", "t" * 200,
             "a+b/c=d~e.f_g-h0123")
MALFORMED = ("nonsense", "x" * 201, "short!", "has spaces in it, sixteen+", "tok\u00e8n-with-accent-1234")


def _bearer(proxy, tok, ip):
    return proxy.post("/api/currentUser", headers={"Authorization": f"Bearer {tok}".encode(), "X-Real-IP": ip})


def test_unknown_but_plausible_tokens_are_stale_not_malformed(db):
    proxy = _peer("172.18.0.1")
    for i, tok in enumerate(PLAUSIBLE):
        for _ in range(15):
            assert _bearer(proxy, tok, f"192.0.2.{70 + i}").status_code == 401
    assert db.query(IpBan).count() == 0   # unknown_token is off by default
    config.apply_overrides({"ip_count_unknown_token": "1"})
    for _ in range(10):
        _bearer(proxy, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "192.0.2.79")
    assert db.query(IpBan).one().reasons == "unknown_token"


def test_malformed_tokens_count_as_bad_requests(db):
    proxy = _peer("172.18.0.1")
    for i, tok in enumerate(MALFORMED):
        for _ in range(10):
            assert _bearer(proxy, tok, f"192.0.2.{80 + i}").status_code == 401
    bans = db.query(IpBan).all()
    assert len(bans) == len(MALFORMED) and {b.reasons for b in bans} == {"bad_request"}


@pytest.mark.parametrize("net", ["127.0.0.1", "127.0.0.0/8", "127.5.0.0/16", "::1", "::/32", "::ffff:127.0.0.1"])
def test_loopback_cannot_be_banned_or_blacklisted_by_hand(db, net):
    admin = make_user(db, "admin")
    r = ipguard.ban(db, net, 60, admin)
    assert not isinstance(r, IpBan) and "loopback" in str(r)
    r = ipguard.add_entry(db, "deny", net, "", admin)
    assert r is not None and "loopback" in str(r)
    db.commit()
    assert db.query(IpBan).count() == 0 and db.query(IpListEntry).count() == 0
    assert ipguard.add_entry(db, "allow", "127.0.0.1", "", admin) is None   # the whitelist may name it


def test_record_attempt_counts_by_source(db):
    for source, reason in (("admin", "admin"), ("email", "account"), ("reset", "account"),
                           ("download", "download")):
        ip = f"192.0.2.{len(reason) + (10 if source == 'reset' else 0)}"
        for _ in range(10):
            security.record_attempt(db, source, "", ip, False, "bad_credentials")
        db.commit()
        b = db.query(IpBan).filter_by(ip_key=ip).one()
        assert b.reasons == reason


def test_loopback_never_banned(db):
    for ip in ("127.0.0.1", "127.8.8.8", "::1"):
        _fails(db, ip, 50)
        assert ipguard.check(ip) is None
    assert db.query(IpBan).count() == 0


def test_one_notification_per_ban_and_first_bad_request_only(client, db, mail_on):
    make_user(db, "admin")
    _rule(db, "security.ip_blocked")
    _rule(db, "security.bad_request")
    _fails(db, "198.51.100.20", 10, "admin")
    _fails(db, "198.51.100.20", 5, "client")   # banned already: nothing new
    [n] = _outbox(db, "security.ip_blocked")
    data = json.loads(n.payload)
    assert data["ip"] == "198.51.100.20" and data["minutes"] == 60 and data["long"] is False
    assert data["attempts"] == 10 and data["reasons"] == ["admin"]
    for _ in range(3):
        client.post("/api/login", content=b"[1]", headers={"X-Real-IP": "198.51.100.30"})
    assert len(_outbox(db, "security.bad_request")) == 1
    client.post("/api/login", content=b"[1]", headers={"X-Real-IP": "198.51.100.31"})
    assert len(_outbox(db, "security.bad_request")) == 2


def test_first_in_window_restarts_after_the_window(monkeypatch):
    now = utcnow()
    monkeypatch.setattr(ipguard, "utcnow", lambda: now)
    assert ipguard.first_in_window("192.0.2.5", "x") and not ipguard.first_in_window("192.0.2.5", "x")
    assert ipguard.first_in_window("192.0.2.5", "y")
    monkeypatch.setattr(ipguard, "utcnow", lambda: now + timedelta(minutes=11))
    assert ipguard.first_in_window("192.0.2.5", "x")


def test_counter_window_restarts(db, monkeypatch):
    now = utcnow()
    monkeypatch.setattr(ipguard, "utcnow", lambda: now)
    _fails(db, "192.0.2.6", 9)
    monkeypatch.setattr(ipguard, "utcnow", lambda: now + timedelta(minutes=11))
    _fails(db, "192.0.2.6", 9)
    assert db.query(IpBan).count() == 0


def test_notices_capped_per_minute(monkeypatch):
    now = utcnow()
    monkeypatch.setattr(ipguard, "utcnow", lambda: now)
    assert sum(ipguard.notice_allowed() for _ in range(250)) == 200
    monkeypatch.setattr(ipguard, "utcnow", lambda: now + timedelta(seconds=61))
    assert ipguard.notice_allowed()


def test_ban_expires(db, monkeypatch):
    _fails(db, "192.0.2.7", 10)
    assert ipguard.check("192.0.2.7") is not None
    later = utcnow() + timedelta(minutes=61)
    monkeypatch.setattr(ipguard, "utcnow", lambda: later)
    assert ipguard.check("192.0.2.7") is None


def test_bans_survive_restart(db):
    admin = make_user(db, "admin")
    _fails(db, "192.0.2.8", 10)
    ipguard.add_entry(db, "deny", "203.0.113.0/24", "", admin)
    db.commit()
    ipguard.reset()
    assert ipguard.check("192.0.2.8") is None and ipguard.check("203.0.113.1") is None
    ipguard.reload(db)
    assert ipguard.check("192.0.2.8").reason == "ban"
    assert ipguard.check("203.0.113.1").reason == "deny"


def test_refused_requests_counted(client, db):
    _fails(db, "192.0.2.9", 10)
    for _ in range(3):
        client.get("/admin/login", headers={"X-Real-IP": "192.0.2.9"})
    [b] = db.query(IpBan).all()
    assert ipguard.refused(b.id) == 3


def test_memory_is_bounded(db, monkeypatch):
    monkeypatch.setattr(ipguard, "MAX_KEYS", 50)
    for i in range(51):
        ipguard.fail(db, f"10.0.{i // 250}.{i % 250}", "client")
        ipguard.first_in_window(f"10.0.{i // 250}.{i % 250}")
    assert len(ipguard._counts) == 50 and len(ipguard._first) == 50
    assert "10.0.0.0" not in ipguard._counts   # the one idle for longest went first


def test_memory_default_limit():
    assert ipguard.MAX_KEYS == 20_000


def test_settings_migrated_from_old_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(app_db, "_engine", app_db._engine)
    monkeypatch.setattr(app_db, "_SessionLocal", app_db._SessionLocal)
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE settings (key VARCHAR(64) PRIMARY KEY, value TEXT);
    INSERT INTO settings (key, value) VALUES ('cfg.max_fail_per_ip', '25'), ('cfg.fail_window_minutes', '30');
    """)
    con.commit()
    con.close()
    url = f"sqlite:///{path}"
    app_db.init_engine(url)
    with app_db.SessionLocal() as s:
        rows = {r.key: r.value for r in s.query(Setting)}
        assert rows["cfg.ip_max_fail"] == "25" and rows["cfg.ip_window_minutes"] == "30"
        assert "cfg.max_fail_per_ip" not in rows and "cfg.fail_window_minutes" not in rows
        s.query(Setting).filter_by(key="cfg.ip_max_fail").one().value = "12"
        s.commit()
    app_db.init_engine(url)   # second start: the admin's value stays
    with app_db.SessionLocal() as s:
        assert s.get(Setting, "cfg.ip_max_fail").value == "12"
    app_db._engine.dispose()


PROTECT = {"ip_max_fail": "10", "ip_window_minutes": "10", "ip_ban_minutes": "60", "ip_recidive_bans": "3",
           "ip_recidive_hours": "24", "ip_long_ban_days": "7", "ip_count_admin": "1", "ip_count_client": "1",
           "ip_count_account": "1", "ip_count_download": "1", "ip_count_bad_request": "1"}


def test_protection_page_admin_only_and_validates_ranges(client, db):
    from app.config import get_settings
    make_user(db, "mario", admin=False)
    admin_login(client, db, "mario")
    assert client.get("/admin/protection", follow_redirects=False).headers["location"] == "/admin/?m=forbidden"
    csrf = get_csrf(client.get("/admin/").text)
    assert client.post("/admin/protection", data={**PROTECT, "csrf": csrf}).status_code == 403
    client.post("/admin/logout", data={"csrf": csrf})
    make_user(db, "admin")
    admin_login(client, db, "admin")
    page = client.get("/admin/protection")
    assert page.status_code == 200 and "/admin/blocked-ips" in page.text
    csrf = get_csrf(page.text)
    for bad in ({"ip_max_fail": "2"}, {"ip_max_fail": "501"}, {"ip_window_minutes": "0"},
                {"ip_ban_minutes": "10081"}, {"ip_recidive_bans": "1"}, {"ip_recidive_bans": "21"},
                {"ip_recidive_hours": "721"}, {"ip_long_ban_days": "366"}, {"ip_max_fail": "x"}):
        r = client.post("/admin/protection", data={**PROTECT, **bad, "csrf": csrf})
        assert r.status_code == 400, bad
    db.expire_all()
    assert db.query(Setting).filter(Setting.key.like("cfg.ip_%")).count() == 0
    r = client.post("/admin/protection", data={**PROTECT, "ip_max_fail": "5", "ip_recidive_bans": "0",
                                                "ip_count_unknown_token": "1", "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303
    s = get_settings()
    assert (s.ip_max_fail, s.ip_recidive_bans, s.ip_count_unknown_token) == (5, 0, "1")
    data = {k: v for k, v in PROTECT.items() if k != "ip_count_admin"}   # an unticked box is not sent
    client.post("/admin/protection", data={**data, "csrf": csrf})
    assert get_settings().ip_count_admin == "0"
    assert db.query(AdminLog).filter_by(action="settings_edit").count() == 2
    # the per-address values moved here: the Settings page no longer shows them
    settings = client.get("/admin/settings").text
    assert 'name="ip_max_fail"' not in settings and 'name="max_fail_per_ip"' not in settings
    assert 'name="max_fail_per_user"' in settings


def test_blocked_ips_page_admin_only(client, db):
    make_user(db, "mario", admin=False)
    admin_login(client, db, "mario")
    assert client.get("/admin/blocked-ips", follow_redirects=False).status_code != 200
    csrf = get_csrf(client.get("/admin/").text)
    for path in ("unban", "ban", "allow", "deny", "entry/delete"):
        r = client.post(f"/admin/blocked-ips/{path}", data={"csrf": csrf, "network": "192.0.2.0/24",
                                                            "minutes": "5", "ban_id": "1", "entry_id": "1"})
        assert r.status_code == 403, path
    assert db.query(IpListEntry).count() == 0 and db.query(IpBan).count() == 0


def test_fail2ban_hint_shown_when_the_log_is_on(client, db):
    _admin(client, db)
    _fails(db, "192.0.2.10", 10)
    page = client.get("/admin/blocked-ips").text
    assert "fail2ban-client set rustfox-admincp unbanip 192.0.2.10" in page
    config.apply_overrides({"security_log": "0"})
    assert "fail2ban-client" not in client.get("/admin/blocked-ips").text


@pytest.mark.parametrize("path", ["/admin/blocked-ips", "/admin/protection"])
def test_pages_render_for_admin(client, db, path):
    _admin(client, db)
    assert client.get(path).status_code == 200


# ---------------------------------------------------------------- fix round 1

@pytest.mark.parametrize("net", ["0.0.0.0/0", "::/0", "10.0.0.0/7", "2001:db8::/31"])
def test_too_wide_networks_refused(db, net):
    admin = make_user(db, "admin")
    for kind in ("allow", "deny"):
        err = ipguard.add_entry(db, kind, net, "", admin)
        assert err and "too wide" in str(err)
    assert not isinstance(ipguard.ban(db, net, 60, admin), IpBan)
    assert db.query(IpListEntry).count() == 0 and db.query(IpBan).count() == 0


def test_widest_allowed_networks_accepted(db):
    admin = make_user(db, "admin")
    assert ipguard.add_entry(db, "deny", "10.0.0.0/8", "", admin) is None
    assert ipguard.add_entry(db, "allow", "2001:db8::/32", "", admin) is None
    assert isinstance(ipguard.ban(db, "11.0.0.0/8", 60, admin), IpBan)


def test_manual_ban_overlapping_the_whitelist_refused(db):
    admin = make_user(db, "admin")
    ipguard.add_entry(db, "allow", "198.51.100.0/24", "", admin)
    err = ipguard.ban(db, "198.51.100.7", 60, admin)
    assert not isinstance(err, IpBan) and "198.51.100.0/24" in str(err)


def test_expired_bans_swept_from_memory(db, monkeypatch):
    monkeypatch.setattr(ipguard, "SWEEP_AT", 5)
    now = utcnow()
    monkeypatch.setattr(ipguard, "utcnow", lambda: now)
    for i in range(5):
        _fails(db, f"192.0.2.{i + 1}", 10)
    assert len(ipguard._bans) == 5
    monkeypatch.setattr(ipguard, "utcnow", lambda: now + timedelta(minutes=61))
    _fails(db, "192.0.2.100", 10)   # the 6th ban passes the threshold: the expired ones go
    assert list(ipguard._bans) == ["192.0.2.100"]
    monkeypatch.setattr(ipguard, "utcnow", lambda: now + timedelta(minutes=200))
    ipguard.sweep()   # the hourly cleanup
    assert ipguard._bans == {}


def test_hourly_prune_sweeps(db, monkeypatch):
    from app import main
    called = []
    monkeypatch.setattr(ipguard, "sweep", lambda: called.append(1))
    main._prune_once()
    assert called


def test_unparseable_address_never_counted(db):
    for ip in ("", "testclient", "unix:/run/x.sock"):
        _fails(db, ip, 30)
    assert db.query(IpBan).count() == 0


def _peer(ip):
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app, client=(ip, 40000))


def test_private_peer_without_real_ip_never_counted(db):
    make_user(db, "admin")
    proxy = _peer("172.18.0.1")
    for _ in range(15):
        proxy.post("/api/login", json={"username": "ghost", "password": "x"})
    assert proxy.get("/admin/login").status_code == 200
    assert db.query(IpBan).count() == 0
    for _ in range(10):   # the same proxy passing on a client's address: that one is counted
        proxy.post("/api/login", json={"username": "ghost", "password": "x"}, headers={"X-Real-IP": "192.0.2.50"})
    assert db.query(IpBan).one().ip_key == "192.0.2.50"
    assert proxy.get("/admin/login").status_code == 200


def test_private_address_through_the_proxy_is_counted_after_a_direct_request(db):
    make_user(db, "admin")
    lan = _peer("192.168.1.5")
    lan.post("/api/login", json={"username": "ghost", "password": "x"})   # direct, no header: exempt
    assert db.query(IpBan).count() == 0
    proxy = _peer("172.18.0.1")
    for _ in range(10):   # later through the proxy, with its own address in X-Real-IP: counted
        proxy.post("/api/login", json={"username": "ghost", "password": "x"}, headers={"X-Real-IP": "192.168.1.5"})
    assert db.query(IpBan).one().ip_key == "192.168.1.5"
    assert proxy.get("/admin/login", headers={"X-Real-IP": "192.168.1.5"}).status_code == 403
    assert ipguard._exempt.get() is False   # nothing leaks out of a request


def test_sync_endpoint_sees_the_exemption(db):
    proxy = _peer("172.18.0.1")
    bad = {"Authorization": "Bearer " + "x" * 300}   # require_user is a sync dependency (thread pool)
    for _ in range(15):
        assert proxy.post("/api/currentUser", headers=bad).status_code == 401
    assert db.query(IpBan).count() == 0
    for _ in range(10):
        proxy.post("/api/currentUser", headers={**bad, "X-Real-IP": "192.0.2.51"})
    assert db.query(IpBan).one().ip_key == "192.0.2.51"


def test_cli_unban(db, capsys):
    from app.cli import main as cli
    admin = make_user(db, "admin")
    _fails(db, "192.0.2.60", 10)
    _fails(db, "192.0.2.61", 10)
    ipguard.add_entry(db, "deny", "203.0.113.0/24", "", admin)
    db.commit()
    assert cli(["unban", "not-an-ip"]) == 2
    assert cli(["unban", "203.0.113.9"]) == 0
    out = capsys.readouterr().out
    assert "203.0.113.0/24" in out and "restart" in out.lower()
    db.expire_all()
    assert db.query(IpListEntry).count() == 0
    assert cli(["unban", "192.0.2.60"]) == 0
    db.expire_all()
    assert {b.ip_key for b in db.query(IpBan).filter(IpBan.closed_at.is_(None))} == {"192.0.2.61"}
    assert cli(["unban", "all"]) == 0
    db.expire_all()
    assert db.query(IpBan).filter(IpBan.closed_at.is_(None)).count() == 0 and db.query(IpBan).count() == 2


def _old_db(tmp_path, monkeypatch, sql):
    monkeypatch.setattr(app_db, "_engine", app_db._engine)
    monkeypatch.setattr(app_db, "_SessionLocal", app_db._SessionLocal)
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(sql)
    con.commit()
    con.close()
    app_db.init_engine(f"sqlite:///{path}")
    with app_db.SessionLocal() as s:
        rows = {r.key: r.value for r in s.query(Setting) if r.key.startswith("cfg.")}
    app_db._engine.dispose()
    return rows


def test_upgrade_without_saved_values_keeps_the_old_defaults(tmp_path, monkeypatch):
    rows = _old_db(tmp_path, monkeypatch, """
    CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(64) UNIQUE, password_hash VARCHAR(255),
                        is_admin BOOLEAN DEFAULT 0);
    INSERT INTO users (id, username, password_hash, is_admin) VALUES (1, 'admin', 'x', 1);
    """)
    assert rows == {"cfg.ip_max_fail": "20", "cfg.ip_window_minutes": "15"}


def test_upgrade_with_one_saved_value(tmp_path, monkeypatch):
    rows = _old_db(tmp_path, monkeypatch, """
    CREATE TABLE settings (key VARCHAR(64) PRIMARY KEY, value TEXT);
    INSERT INTO settings (key, value) VALUES ('cfg.fail_window_minutes', '30');
    """)
    assert rows == {"cfg.ip_max_fail": "20", "cfg.ip_window_minutes": "30"}


def test_new_install_gets_the_new_defaults(tmp_path, monkeypatch):
    assert _old_db(tmp_path, monkeypatch, "CREATE TABLE unrelated (id INTEGER);") == {}


def test_unban_refuses_an_ended_ban(client, db):
    csrf = _admin(client, db)
    _fails(db, "192.0.2.70", 10)
    [ban] = db.query(IpBan).all()
    ipguard.first_in_window("192.0.2.70", "bad_request")
    assert ipguard.unban(db, ban.id) is not None
    db.commit()
    assert ipguard.first_in_window("192.0.2.70", "bad_request")   # its notice slot was reset too
    r = client.post("/admin/blocked-ips/unban", data={"csrf": csrf, "ban_id": str(ban.id)})
    assert r.status_code == 400
    assert db.query(AdminLog).filter_by(action="ip_unblock").count() == 0


@pytest.mark.parametrize("path", ["/admin/protection", "/admin/blocked-ips/ban", "/admin/blocked-ips/deny",
                                  "/admin/blocked-ips/allow", "/admin/blocked-ips/unban",
                                  "/admin/blocked-ips/entry/delete"])
def test_posts_need_the_csrf_token(client, db, path):
    _admin(client, db)
    r = client.post(path, data={"network": "192.0.2.0/24", "minutes": "5", "ban_id": "1", "entry_id": "1",
                                **PROTECT})
    assert r.status_code == 403
    assert db.query(IpBan).count() == 0 and db.query(IpListEntry).count() == 0


def test_blocked_page_csp_allows_images_and_healthz_is_exact(client, db):
    _fails(db, "192.0.2.80", 10)
    r = client.get("/admin/login", headers={"X-Real-IP": "192.0.2.80"})
    assert "img-src 'self'" in r.headers["content-security-policy"]
    assert client.get("/healthz", headers={"X-Real-IP": "192.0.2.80"}).status_code == 200
    assert client.get("/healthzx", headers={"X-Real-IP": "192.0.2.80"}).status_code == 403


def test_fail2ban_hint_for_ipv6_explains_single_addresses(client, db):
    _admin(client, db)
    _fails(db, "2001:db8::5", 10)
    page = client.get("/admin/blocked-ips").text
    assert "unbanip 2001:db8" not in page and "single addresses" in page
