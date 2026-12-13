"""The daily check for a newer RustFox AdminCP: version picking, one notification per version, the banner."""
import json
from datetime import timedelta

import httpx
import pytest

from app import admincp_update, notify_rules, settings_store
from app.db import utcnow
from app.models import NotifyOutbox, NotifyRule, UserNotifyOptout
from conftest import admin_login, make_user

pytestmark = pytest.mark.usefixtures("mail_on")   # email rows exist only with email set up


@pytest.fixture(autouse=True)
def reset_cache():
    admincp_update.reset_cache()
    yield
    admincp_update.reset_cache()


def tags_client(names, calls=None):
    def handler(request):
        if calls is not None:
            calls.append(request)
        return httpx.Response(200, json=[{"name": n} for n in names])
    return httpx.Client(transport=httpx.MockTransport(handler))


def rows(db):
    return db.query(NotifyOutbox).filter_by(event="admincp.update_available").order_by(NotifyOutbox.id).all()


def test_parse_and_pick_highest_tag():
    assert admincp_update.parse_version("v2026.12.14") == (2026, 12, 14)
    assert admincp_update.parse_version("beta") is None
    assert admincp_update.parse_version("v2026.12") is None
    assert admincp_update.parse_version("v1.2.3-rc1") is None
    c = tags_client(["v2026.12.9", "v2026.12.14", "beta", "v2027.1.1"])
    assert admincp_update.latest_version(c) == "2027.1.1"
    assert admincp_update.latest_version(tags_client(["beta"])) is None


def test_request_is_polite(monkeypatch):
    calls = []
    admincp_update.latest_version(tags_client(["v2027.1.1"], calls))
    assert calls[0].headers["user-agent"].startswith("RustFox-AdminCP/")


def test_notifies_admins_once_per_version(db):
    admin = make_user(db, "admin")
    settings_store.put_value(db, notify_rules.TELEGRAM_TOKEN, "123:abc")
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, "-1")
    db.commit()
    # an opt-out must not matter: the notice is fixed
    db.add(UserNotifyOptout(user_id=admin.id, via_group_id=None, target_group_id=None,
                            event="admincp.update_available"))
    db.commit()
    c = tags_client(["v2099.1.1"])
    assert admincp_update.check(db, c) == "2099.1.1"
    db.commit()
    got = rows(db)
    assert sorted((r.channel, r.target) for r in got) == [("email", str(admin.id)), ("telegram", "-1")]
    payload = json.loads(got[0].payload)
    assert payload["version"] == "2099.1.1"
    assert payload["url"] == "https://github.com/RedFoxy/RustFox-AdminCP/releases/tag/v2099.1.1"
    # the next check, a day later, finds the same version: nothing new
    settings_store.put_value(db, "admincp.last_check", (utcnow() - timedelta(hours=25)).isoformat())
    db.commit()
    admincp_update.check(db, c)
    db.commit()
    assert len(rows(db)) == 2


def test_checks_at_most_once_a_day(db):
    make_user(db, "admin")
    calls = []
    c = tags_client(["v2099.1.1"], calls)
    admincp_update.check(db, c)
    admincp_update.check(db, c)
    assert len(calls) == 1


def test_admin_with_a_rule_is_not_duplicated(db):
    make_user(db, "admin")
    db.add(NotifyRule(group_id=None, event="admincp.update_available", email=True))
    db.commit()
    admincp_update.check(db, tags_client(["v2099.1.1"]))
    db.commit()
    assert len(rows(db)) == 1


def test_no_telegram_without_a_bot_token(db):
    make_user(db, "admin")
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, "-1")
    db.commit()
    admincp_update.check(db, tags_client(["v2099.1.1"]))
    db.commit()
    assert [r.channel for r in rows(db)] == ["email"]


def test_same_or_older_version_is_silent(db):
    make_user(db, "admin")
    from app.version import __version__
    assert admincp_update.check(db, tags_client([f"v{__version__}", "v2020.1.1"])) is None
    db.commit()
    assert rows(db) == []
    assert admincp_update.available() is None


def test_message_names_version_and_link(db):
    from app import notify_format
    make_user(db, "admin")
    admincp_update.check(db, tags_client(["v2099.1.1"]))
    db.commit()
    text = "\n".join(notify_format.summarize(rows(db), "en", html=False))
    assert "2099.1.1" in text and "releases/tag/v2099.1.1" in text


def test_banner_only_for_admins(client, db):
    make_user(db, "admin")
    make_user(db, "tec", admin=False)
    admincp_update.check(db, tags_client(["v2099.1.1"]))
    db.commit()
    admin_login(client, db)
    page = client.get("/admin/devices")
    assert "RustFox AdminCP 2099.1.1" in page.text
    assert "releases/tag/v2099.1.1" in page.text
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app, headers={"Origin": "http://testserver"}) as c2:
        admin_login(c2, db, "tec")
        assert "2099.1.1" not in c2.get("/admin/devices").text


def test_no_banner_for_the_same_version(client, db):
    from app.version import __version__
    make_user(db, "admin")
    admincp_update.check(db, tags_client([f"v{__version__}"]))
    admin_login(client, db)
    assert "releases/tag" not in client.get("/admin/devices").text


def test_cache_loads_lazily_from_settings(db):
    settings_store.put_value(db, "admincp.latest", "2099.1.1")
    db.commit()
    assert admincp_update.available() == "2099.1.1"


def test_disabled_and_network_errors(db, monkeypatch):
    make_user(db, "admin")
    calls = []
    from dataclasses import replace
    from app import config
    monkeypatch.setattr(admincp_update, "get_settings", lambda: replace(config.base_settings(), update_check=False))
    assert admincp_update.check(db, tags_client(["v2099.1.1"], calls)) is None
    assert calls == [] and admincp_update.available() is None
    monkeypatch.undo()
    admincp_update.reset_cache()

    def boom(request):
        raise httpx.ConnectError("no route", request=request)
    c = httpx.Client(transport=httpx.MockTransport(boom))
    assert admincp_update.check(db, c) is None
    assert rows(db) == []


def test_follows_github_pagination():
    seen = []
    nxt = "https://api.github.com/repositories/1/tags?per_page=100&page=2"

    def handler(request):
        seen.append(str(request.url))
        if request.url.params.get("page") == "2":
            return httpx.Response(200, json=[{"name": "v2099.1.1"}])
        return httpx.Response(200, json=[{"name": f"v2026.1.{i}"} for i in range(100)],
                              headers={"Link": f'<{nxt}>; rel="next", <{nxt}>; rel="last"'})
    c = httpx.Client(transport=httpx.MockTransport(handler))
    assert admincp_update.latest_version(c) == "2099.1.1"
    assert seen == [admincp_update.TAGS_API + "?per_page=100", nxt]


def test_pagination_stops_at_the_page_cap():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=[{"name": "v2099.1.1"}],
                              headers={"Link": '<https://api.github.com/repositories/1/tags?page=9>; rel="next"'})
    admincp_update.latest_version(httpx.Client(transport=httpx.MockTransport(handler)))
    assert len(calls) == admincp_update.MAX_PAGES


def test_a_failed_check_is_retried_at_the_next_pass(db):
    make_user(db, "admin")

    def boom(request):
        raise httpx.ConnectError("no route", request=request)
    assert admincp_update.check(db, httpx.Client(transport=httpx.MockTransport(boom))) is None
    assert settings_store.get_value(db, admincp_update.LAST_CHECK) == ""   # not counted as today's check
    calls = []
    assert admincp_update.check(db, tags_client(["v2099.1.1"], calls)) == "2099.1.1"
    assert len(calls) == 1 and settings_store.get_value(db, admincp_update.LAST_CHECK)
