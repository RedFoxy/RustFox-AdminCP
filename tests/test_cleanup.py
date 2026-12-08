"""Fixes and checks from the 2026.12.8 code review."""
from datetime import timedelta

from sqlalchemy import inspect

from app import addressbook as ab
from app import i18n
from app.db import get_engine, init_engine, utcnow
from app.models import AbBook, AbPeer, AbRule, AdminLog, Device, Group, User
from conftest import admin_login, get_csrf, make_user


def test_devices_most_recently_seen_first(client, db):
    make_user(db)
    now = utcnow()
    db.add_all([Device(rd_id="111", hostname="pc-old", last_seen=now - timedelta(days=3)),
                Device(rd_id="222", hostname="pc-new", last_seen=now),
                Device(rd_id="333", hostname="pc-never")])
    db.commit()
    admin_login(client, db)
    page = client.get("/admin/devices").text
    assert page.index("pc-new") < page.index("pc-old") < page.index("pc-never")


def test_turnstile_key_messages_are_translated():
    for msg in ("Can't reach Cloudflare right now: try again later.", "Cloudflare doesn't recognise this Secret Key."):
        assert i18n.gettext("it", msg) != msg


def test_cli_create_admin_checks_the_username(db, capsys):
    from app.cli import main
    assert main(["create-admin", "admin"]) == 1
    assert "too easy to guess" in capsys.readouterr().out
    assert main(["create-admin", "a b"]) == 1
    assert db.query(User).count() == 0


def test_panel_username_rules(client, db):
    make_user(db)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/users/new").text)
    base = {"password": "a long enough password 1", "email": "", "csrf": csrf}
    r = client.post("/admin/users/new", data={**base, "username": "ab", "email": "ab@example.org"})
    assert r.status_code == 400   # at least 3 characters now
    r = client.post("/admin/users/new", data={**base, "username": "root", "email": "r@example.org", "is_admin": "1"})
    assert r.status_code == 400 and "too easy to guess" in r.text
    r = client.post("/admin/users/new", data={**base, "username": "root", "email": "r@example.org"},
                    follow_redirects=False)
    assert r.status_code == 303   # fine for a plain user


def test_log_pager_follows_page_size(client, db):
    from app import admin_pages
    me = make_user(db)
    db.add_all([AdminLog(user_id=me.id, username="admin", action=f"a{i}") for i in range(admin_pages.PAGE + 5)])
    db.commit()
    admin_login(client, db)
    assert "?p=2" in client.get("/admin/log").text
    assert "?p=3" not in client.get("/admin/log?p=2").text


def test_assignment_details_are_in_english_and_translated(client, db):
    make_user(db)
    g = Group(name="Tecnici")
    db.add(g)
    db.commit()
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/ab").text)
    client.post("/admin/ab/new", data={"name": "Clienti", "csrf": csrf})
    bid = db.query(AbBook).filter_by(name="Clienti").one().id
    client.post(f"/admin/ab/{bid}/rules/add", data={"target": f"g:{g.id}", "rule": "2", "csrf": csrf})
    db.expire_all()
    assert "group Tecnici" in db.query(AdminLog).filter_by(action="ab_share").one().detail
    client.get("/lang/it?next=/admin/ab")
    assert "gruppo Tecnici" in client.get("/admin/ab").text


def test_shared_books_take_the_highest_rule(db):
    g = Group(name="Tecnici")
    db.add(g)
    db.commit()
    mario = make_user(db, "mario", admin=False, group_id=g.id)
    boss = make_user(db, "boss")
    books = [AbBook(guid=ab.new_guid(), name=n, personal=False) for n in ("A", "B", "C")]
    db.add_all(books)
    db.flush()
    db.add_all([AbRule(book_id=books[0].id, user_id=mario.id, rule=ab.READ),
                AbRule(book_id=books[0].id, group_id=g.id, rule=ab.FULL),
                AbRule(book_id=books[1].id, group_id=g.id, rule=ab.WRITE)])
    db.commit()
    assert [(b.name, r) for b, r in ab.shared_books_for(db, mario)] == [("A", ab.FULL), ("B", ab.WRITE)]
    assert [(b.name, r) for b, r in ab.shared_books_for(db, boss)] == [("A", 3), ("B", 3), ("C", 3)]


def test_add_devices_respects_the_contact_limit(client, db, monkeypatch):
    make_user(db)
    db.add_all([Device(rd_id=str(n), hostname=f"pc{n}") for n in (111, 222, 333)])
    db.commit()
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/ab").text)
    client.post("/admin/ab/new", data={"name": "Clienti", "csrf": csrf})
    bid = db.query(AbBook).filter_by(name="Clienti").one().id
    db.add(AbPeer(book_id=bid, rd_id="999"))
    db.commit()
    ids = [str(d.id) for d in db.query(Device)]
    monkeypatch.setattr(ab, "MAX_PEERS_PER_BOOK", 2)   # one contact already there, room for one more
    r = client.post(f"/admin/ab/{bid}/peers/add-devices", data={"device": ids, "csrf": csrf})
    assert r.status_code == 400 and db.query(AbPeer).count() == 1
    monkeypatch.setattr(ab, "MAX_PEERS_PER_BOOK", 1000)
    r = client.post(f"/admin/ab/{bid}/peers/add-devices", data={"device": ids, "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and db.query(AbPeer).count() == 4


def test_indexes_are_brought_up_to_date():
    eng = get_engine()
    with eng.begin() as conn:
        conn.exec_driver_sql('DROP INDEX IF EXISTS "ix_client_tokens_user_id"')
        conn.exec_driver_sql('CREATE INDEX "ix_audit_conn_nonce" ON audit_conn (nonce)')
    init_engine(str(eng.url))
    names = {i["name"] for t in ("client_tokens", "audit_conn", "login_attempts")
             for i in inspect(get_engine()).get_indexes(t)}
    assert "ix_client_tokens_user_id" in names and "ix_login_attempts_ipkey_time" in names
    assert "ix_audit_conn_nonce" not in names and "ix_login_attempts_ip_time" not in names
