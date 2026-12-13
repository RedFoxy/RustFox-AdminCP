"""Admins unlock locked users (addresses: see test_ipguard)."""
from datetime import timedelta

from app.db import utcnow
from app.models import AdminLog, IpBan
from conftest import admin_login, get_csrf, make_user, USER_PW


def _lock(db, u, panel=True, client=True):
    until = utcnow() + timedelta(minutes=15)
    if panel:
        u.locked_until = until
    if client:
        u.client_locked_until = until
    db.commit()


def _admin(client, db):
    make_user(db, "admin")
    admin_login(client, db, "admin")
    return get_csrf(client.get("/admin/users").text)


def test_admin_unlocks_user_both_scopes(client, db):
    csrf = _admin(client, db)
    u = make_user(db, "tec", USER_PW, admin=False, totp=False)
    u.failed_count, u.client_failed_count = 3, 2
    _lock(db, u)
    page = client.get(f"/admin/users/{u.id}").text
    assert "Unlock" in page and "Unlock" in page
    assert "locked" in client.get("/admin/users").text.lower()
    r = client.post(f"/admin/users/{u.id}/unlock", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(u)
    assert (u.locked_until, u.client_locked_until, u.failed_count, u.client_failed_count) == (None, None, 0, 0)
    assert db.query(AdminLog).filter_by(action="user_unlock").count() == 1
    assert "Locked until" not in client.get(f"/admin/users/{u.id}").text


def test_lock_reason_by_scope(client, db):
    _admin(client, db)
    u = make_user(db, "tec", USER_PW, admin=False, totp=False)
    _lock(db, u, panel=True, client=False)
    html = client.get(f"/admin/users/{u.id}").text
    assert "Locked until" in html and "in the panel." in html
    u.locked_until = None
    _lock(db, u, panel=False, client=True)
    assert "RustDesk client" in client.get(f"/admin/users/{u.id}").text


def test_non_admin_cannot_unlock(client, db):
    make_user(db, "tec", admin=False)
    u = make_user(db, "other", USER_PW, admin=False, totp=False)
    _lock(db, u)
    admin_login(client, db, "tec")
    csrf = get_csrf(client.get("/admin/").text)
    r = client.post(f"/admin/users/{u.id}/unlock", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code in (302, 303, 403, 404) and r.headers.get("location") != f"/admin/users/{u.id}?m=unlocked"
    db.refresh(u)
    assert u.locked_until is not None
    r = client.post("/admin/blocked-ips/ban", data={"csrf": csrf, "network": "1.2.3.4", "minutes": "5"},
                    follow_redirects=False)
    assert r.status_code != 200 and db.query(IpBan).count() == 0
    assert client.get("/admin/blocked-ips", follow_redirects=False).status_code != 200
