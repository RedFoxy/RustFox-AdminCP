import json

from app import addressbook as ab
from app.models import AbBook, AbPeer, AbRule, AddressBook, Group, User
from conftest import DEV, USER_PW, admin_login, get_csrf, make_user
from test_api import auth, login


def tok(client, db, username, **kw):
    if not db.query(User).filter_by(username=username).first():
        make_user(db, username=username, pw=USER_PW, admin=False, totp=False, **kw)
    r = login(client, username)
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def shared(db, name="Clienti", **rules):
    b = AbBook(guid=f"guid-{name}", name=name, personal=False)
    db.add(b)
    db.commit()
    return b


def rule(db, book, rule, user=None, group=None):
    db.add(AbRule(book_id=book.id, user_id=user.id if user else None, group_id=group.id if group else None, rule=rule))
    db.commit()


def profiles(client, t):
    r = client.post("/api/ab/shared/profiles?current=1&pageSize=100", headers=auth(t))
    assert r.status_code == 200
    return {p["name"]: p["rule"] for p in r.json()["data"]}


def test_personal_book_and_legacy_migration(client, db):
    t = tok(client, db, "mario")
    u = db.query(User).filter_by(username="mario").one()
    legacy = {"tags": ["casa"], "peers": [{"id": "10.0.10.153", "alias": "Mac", "tags": ["casa", "x"], "hash": "h1",
                                           "username": "bob", "hostname": "mac", "platform": "Mac OS"}],
              "tag_colors": json.dumps({"casa": 4294901760})}
    db.add(AddressBook(user_id=u.id, data=json.dumps(legacy)))
    db.commit()
    r = client.post("/api/ab/personal", headers=auth(t))
    guid = r.json()["guid"]
    assert client.post("/api/ab/personal", headers=auth(t)).json()["guid"] == guid  # stable
    assert client.post("/api/ab/settings", headers=auth(t)).json()["max_peer_one_ab"] > 0
    peers = client.post(f"/api/ab/peers?current=1&pageSize=100&ab={guid}", headers=auth(t)).json()
    assert peers["total"] == 1
    p = peers["data"][0]
    assert p["id"] == "10.0.10.153" and p["hash"] == "h1" and p["tags"] == ["casa"] and "password" not in p
    assert client.post(f"/api/ab/tags/{guid}", headers=auth(t)).json() == [{"name": "casa", "color": 4294901760}]
    assert profiles(client, t) == {}


def test_shared_visibility_and_rules(client, db):
    g = Group(name="Tecnici")
    db.add(g)
    db.commit()
    a = tok(client, db, "anna", group_id=g.id)
    b = tok(client, db, "bruno")
    c = tok(client, db, "carla")
    anna, bruno = (db.query(User).filter_by(username=n).one() for n in ("anna", "bruno"))
    clienti, ufficio, segreta = shared(db, "Clienti"), shared(db, "Ufficio"), shared(db, "Segreta")
    rule(db, clienti, 1, group=g)
    rule(db, clienti, 2, user=anna)       # the highest one wins
    rule(db, clienti, 1, user=bruno)
    rule(db, ufficio, 3, group=g)
    assert profiles(client, a) == {"Clienti": 2, "Ufficio": 3}
    assert profiles(client, b) == {"Clienti": 1}
    assert profiles(client, c) == {}
    # no access to unassigned address books or other users' personal ones
    assert client.post(f"/api/ab/peers?ab={segreta.guid}", headers=auth(a)).status_code == 404
    personal_a = client.post("/api/ab/personal", headers=auth(a)).json()["guid"]
    assert client.post(f"/api/ab/peers?ab={personal_a}", headers=auth(b)).status_code == 404
    assert client.post(f"/api/ab/peer/add/{personal_a}", json={"id": "1"}, headers=auth(b)).status_code == 404
    # read only: no writes
    r = client.post(f"/api/ab/peer/add/{clienti.guid}", json={"id": "111"}, headers=auth(b))
    assert r.status_code == 403 and "error" in r.json()


def test_admin_sees_all_shared(client, db):
    make_user(db, "boss", pw=USER_PW, admin=True, totp=False)
    shared(db, "Clienti")
    assert profiles(client, tok(client, db, "boss")) == {"Clienti": 3}


def test_shared_crud_from_client(client, db):
    t = tok(client, db, "anna")
    anna = db.query(User).filter_by(username="anna").one()
    bk = shared(db, "Clienti")
    rule(db, bk, 2, user=anna)
    h, g = auth(t), bk.guid
    ok = lambda r: r.status_code == 200 and r.content == b""  # noqa: E731
    assert ok(client.post(f"/api/ab/tag/add/{g}", json={"name": "rossi", "color": 4278190335}, headers=h))
    assert ok(client.post(f"/api/ab/tag/add/{g}", json={"name": "verdi", "color": 4278255360}, headers=h))
    assert ok(client.post(f"/api/ab/peer/add/{g}", json={"id": "111", "alias": "PC Rossi", "tags": ["rossi", "nope"],
                                                           "password": "segreta", "hash": "x"}, headers=h))
    assert ok(client.post(f"/api/ab/peer/add/{g}", json={"id": "222", "tags": ["rossi", "verdi"]}, headers=h))
    assert client.post(f"/api/ab/peer/add/{g}", json={"id": "bad id!"}, headers=h).status_code == 400
    assert ok(client.put(f"/api/ab/peer/update/{g}", json={"id": "111", "note": "ufficio", "forceAlwaysRelay": "true"}, headers=h))
    assert client.put(f"/api/ab/peer/update/{g}", json={"id": "999", "note": "x"}, headers=h).status_code == 404
    assert ok(client.put(f"/api/ab/tag/rename/{g}", json={"old": "rossi", "new": "Rossi Srl"}, headers=h))
    assert ok(client.put(f"/api/ab/tag/update/{g}", json={"name": "verdi", "color": 4294967295}, headers=h))
    peers = {p["id"]: p for p in client.post(f"/api/ab/peers?ab={g}", headers=h).json()["data"]}
    p1 = peers["111"]
    assert p1["tags"] == ["Rossi Srl"] and p1["password"] == "segreta" and "hash" not in p1
    assert p1["note"] == "ufficio" and p1["forceAlwaysRelay"] == "true"
    assert peers["222"]["tags"] == ["Rossi Srl", "verdi"]
    assert ok(client.request("DELETE", f"/api/ab/tag/{g}", json=["verdi"], headers=h))
    assert client.post(f"/api/ab/tags/{g}", headers=h).json() == [{"name": "Rossi Srl", "color": 4278190335}]
    peers = {p["id"]: p for p in client.post(f"/api/ab/peers?ab={g}", headers=h).json()["data"]}
    assert peers["222"]["tags"] == ["Rossi Srl"]
    assert ok(client.request("DELETE", f"/api/ab/peer/{g}", json=["111"], headers=h))
    assert [p["id"] for p in client.post(f"/api/ab/peers?ab={g}", headers=h).json()["data"]] == ["222"]
    assert client.post(f"/api/ab/peers?ab={g}").status_code == 401


def test_admin_web_shared_book(client, db):
    make_user(db)
    g = Group(name="Tecnici")
    db.add(g)
    db.commit()
    t = tok(client, db, "anna", group_id=g.id)
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/ab").text)
    r = client.post("/admin/ab/new", data={"name": "Clienti", "note": "n", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    bid = int(r.headers["location"].split("/")[3].split("?")[0])
    assert client.post("/admin/ab/new", data={"name": "My address book", "csrf": csrf},
                       follow_redirects=False).headers["location"].endswith("ab_name")
    assert client.post("/admin/ab/new", data={"name": "Clienti", "csrf": csrf},
                       follow_redirects=False).headers["location"].endswith("ab_name")
    client.post(f"/admin/ab/{bid}/tags/add", data={"name": "rossi", "color": "#ff0000", "csrf": csrf})
    client.post(f"/admin/ab/{bid}/peers/add", data={"rd_id": "111", "alias": "PC", "tags": ["rossi"],
                                                    "password": "pw", "csrf": csrf})
    client.post(f"/admin/ab/{bid}/rules/add", data={"target": f"g:{g.id}", "rule": "1", "csrf": csrf})
    page = client.get(f"/admin/ab/{bid}")
    assert page.status_code == 200 and "PC" in page.text and "Tecnici" in page.text
    css = client.get(f"/admin/ab/{bid}/tags.css")
    assert "--tag:#ff0000" in css.text and css.headers["content-type"].startswith("text/css")
    # the group member's client sees it, read only
    assert profiles(client, t) == {"Clienti": 1}
    guid = db.get(AbBook, bid).guid
    p = client.post(f"/api/ab/peers?ab={guid}", headers=auth(t)).json()["data"][0]
    assert p == {"id": "111", "alias": "PC", "tags": ["rossi"], "note": "", "username": "", "hostname": "",
                 "platform": "", "password": "pw"}
    # edit contact, tag, permission
    pid = db.query(AbPeer).filter_by(book_id=bid).one().id
    client.post(f"/admin/ab/{bid}/peers/{pid}", data={"alias": "PC Rossi", "tags": [], "clear_password": "1", "csrf": csrf})
    db.expire_all()
    pe = db.get(AbPeer, pid)
    assert pe.alias == "PC Rossi" and pe.password == "" and pe.tags == "[]"
    rid = db.query(AbRule).one().id
    client.post(f"/admin/ab/{bid}/rules/{rid}", data={"rule": "3", "csrf": csrf})
    assert profiles(client, t) == {"Clienti": 3}
    # CSRF required
    assert client.post(f"/admin/ab/{bid}/delete", data={"csrf": "x"}).status_code == 403
    client.post(f"/admin/ab/{bid}/rules/{rid}/delete", data={"csrf": csrf})
    assert profiles(client, t) == {}
    client.post(f"/admin/ab/{bid}/delete", data={"csrf": csrf})
    db.expire_all()
    assert db.query(AbBook).filter_by(personal=False).count() == 0 and db.query(AbPeer).count() == 0


def test_admin_web_personal_book_and_user_delete(client, db):
    make_user(db)
    t = tok(client, db, "mario")
    guid = client.post("/api/ab/personal", headers=auth(t)).json()["guid"]
    client.post(f"/api/ab/peer/add/{guid}", json={"id": "555", "alias": "Casa", "hash": "hh"}, headers=auth(t))
    admin_login(client, db)
    uid = db.query(User).filter_by(username="mario").one().id
    page = client.get(f"/admin/ab/user/{uid}")
    assert page.status_code == 200 and "Casa" in page.text and "Personal address book" in page.text
    csrf = get_csrf(page.text)
    bid = db.query(AbBook).filter_by(guid=guid).one().id
    # assignments make no sense on personal address books
    assert client.post(f"/admin/ab/{bid}/rules/add", data={"target": f"u:{uid}", "csrf": csrf}).status_code == 400
    client.post(f"/admin/users/{uid}/delete", data={"csrf": csrf})
    db.expire_all()
    assert db.query(AbBook).count() == 0 and db.query(AbPeer).count() == 0


def test_add_registered_devices(client, db):
    make_user(db)
    client.post("/api/sysinfo", json={"cpu": "i7", "memory": "16GB", "os": "windows / Windows 11 Pro",
                                       "hostname": "PC-1", "username": "bob", "version": "1.5.4", **DEV})
    admin_login(client, db)
    csrf = get_csrf(client.get("/admin/ab").text)
    r = client.post("/admin/ab/new", data={"name": "Tutti", "csrf": csrf}, follow_redirects=False)
    bid = int(r.headers["location"].split("/")[3].split("?")[0])
    from app.models import Device
    did = db.query(Device).one().id
    client.post(f"/admin/ab/{bid}/peers/add-devices", data={"device": [str(did)], "csrf": csrf})
    p = db.query(AbPeer).one()
    assert (p.rd_id, p.hostname, p.username, p.platform, p.alias) == (DEV["id"], "PC-1", "bob", "Windows", "PC-1")


def test_shared_book_reaches_included_groups(db):
    from app.models import GroupInclude
    tecnici, a = Group(name="tecnici"), Group(name="clienteA")
    db.add_all([tecnici, a])
    db.commit()
    db.add(GroupInclude(group_id=a.id, included_group_id=tecnici.id))
    db.commit()
    red = make_user(db, "red", admin=False, group_id=tecnici.id)
    book = shared(db, "Clienti A")
    rule(db, book, 1, group=a)
    assert ab.user_rule(db, red, book) == 1
    assert [(b.name, r) for b, r in ab.shared_books_for(db, red)] == [("Clienti A", 1)]
    other = make_user(db, "other", admin=False)
    assert ab.user_rule(db, other, book) == 0
