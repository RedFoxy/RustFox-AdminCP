"""Panel levels: Administrator sees everything, User only what concerns them."""
from app.models import AbBook, AbRule, AdminLog, AuditAlarm, AuditConn, ClientToken, Device, Group, User
from conftest import admin_login, get_csrf, make_user


def setup_world(db):
    g = Group(name="Tecnici", share_member_devices=True)   # members see each other's personal devices
    db.add(g)
    db.commit()
    make_user(db, "boss")
    mario = make_user(db, "mario", admin=False, group_id=g.id)
    make_user(db, "luigi", admin=False, group_id=g.id)
    anna = make_user(db, "anna", admin=False)
    luigi = db.query(User).filter_by(username="luigi").one()
    devs = {
        "m1": Device(rd_id="111", hostname="pc-mario", user_id=mario.id),
        "l1": Device(rd_id="222", hostname="pc-luigi", user_id=luigi.id),     # same group
        "a1": Device(rd_id="333", hostname="pc-anna", user_id=anna.id),       # other
        "g1": Device(rd_id="444", hostname="pc-gruppo", group_id=g.id),       # assigned to the group
    }
    db.add_all(devs.values())
    db.add_all([
        AuditConn(rd_id="111", peer_id="999", action="new"),
        AuditConn(rd_id="333", peer_id="111", action="new"),   # started from one of mario's PCs
        AuditConn(rd_id="333", peer_id="888", action="new"),   # does not concern him
        AuditAlarm(rd_id="333", alarm_type=1),
        AuditAlarm(rd_id="111", alarm_type=2),
        AdminLog(user_id=anna.id, username="anna", action="segreto_anna"),
    ])
    db.commit()
    return g, devs


def test_user_can_login_and_sees_only_own_stuff(client, db):
    g, devs = setup_world(db)
    admin_login(client, db, "mario")
    home = client.get("/admin/")
    assert home.status_code == 200 and "/admin/users" not in home.text and "/admin/client" not in home.text
    lst = client.get("/admin/devices").text
    assert "pc-mario" in lst and "pc-luigi" in lst and "pc-gruppo" in lst and "pc-anna" not in lst
    assert client.get(f"/admin/devices/{devs['a1'].id}").status_code == 404
    page = client.get(f"/admin/devices/{devs['m1'].id}")
    assert page.status_code == 200 and 'name="user_id"' not in page.text and "Elimina dal pannello" not in page.text
    conns = client.get("/admin/audit/conn").text
    assert "999" in conns and "111" in conns and "888" not in conns
    alarms = client.get("/admin/audit/alarm").text
    assert "More than 6 attempts in 1 minute" in alarms and "More than 30 failed attempts" not in alarms
    assert "segreto_anna" not in client.get("/admin/log").text


def test_user_blocked_from_admin_pages(client, db):
    g, devs = setup_world(db)
    admin_login(client, db, "mario")
    csrf = get_csrf(client.get("/admin/").text)
    for url in ("/admin/users", "/admin/users/new", "/admin/groups", "/admin/tokens", "/admin/client",
                "/admin/client/install-rustdesk.zip", "/admin/users/1"):
        r = client.get(url, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/admin/?m=forbidden", url
    posts = [("/admin/users/new", {"username": "x", "password": "x" * 20}), ("/admin/groups/new", {"name": "x"}),
             ("/admin/client/download", {"enable": "1"}), (f"/admin/devices/{devs['m1'].id}/delete", {}),
             ("/admin/ab/new", {"name": "Mia"}), ("/admin/users/1/delete", {})]
    for url, data in posts:
        assert client.post(url, data={**data, "csrf": csrf}).status_code == 403, url
    # on their own device they change the alias, not the assignment
    anna = db.query(User).filter_by(username="anna").one()
    client.post(f"/admin/devices/{devs['m1'].id}", data={"alias": "Ufficio", "user_id": str(anna.id), "csrf": csrf})
    db.expire_all()
    d = db.get(Device, devs["m1"].id)
    assert d.alias == "Ufficio" and d.user.username == "mario"
    assert client.post(f"/admin/devices/{devs['a1'].id}", data={"alias": "x", "csrf": csrf}).status_code == 404
    assert db.query(User).count() == 4 and db.query(Device).count() == 4


def test_user_tokens_only_own(client, db):
    setup_world(db)
    from datetime import timedelta
    from app.db import utcnow
    users = {u.username: u for u in db.query(User)}
    mine = ClientToken(token_hash="a" * 64, user_id=users["mario"].id, rd_id="111", expires_at=utcnow() + timedelta(days=1))
    other = ClientToken(token_hash="b" * 64, user_id=users["anna"].id, rd_id="333", expires_at=utcnow() + timedelta(days=1))
    db.add_all([mine, other])
    db.commit()
    admin_login(client, db, "mario")
    page = client.get("/admin/account")
    assert "111" in page.text and "333" not in page.text
    csrf = get_csrf(page.text)
    assert client.post(f"/admin/tokens/{other.id}/revoke", data={"csrf": csrf}).status_code == 404
    r = client.post(f"/admin/tokens/{mine.id}/revoke", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"].startswith("/admin/account")
    db.expire_all()
    assert db.get(ClientToken, mine.id).revoked and not db.get(ClientToken, other.id).revoked


def test_user_address_books_in_panel(client, db):
    g, _ = setup_world(db)
    users = {u.username: u for u in db.query(User)}
    ro = AbBook(guid="g-ro", name="Clienti", personal=False)
    rw = AbBook(guid="g-rw", name="Ufficio", personal=False)
    hidden = AbBook(guid="g-h", name="Segreta", personal=False)
    db.add_all([ro, rw, hidden])
    db.commit()
    db.add_all([AbRule(book_id=ro.id, group_id=g.id, rule=1), AbRule(book_id=rw.id, user_id=users["mario"].id, rule=2)])
    db.commit()
    admin_login(client, db, "mario")
    lst = client.get("/admin/ab").text
    assert "Clienti" in lst and "Ufficio" in lst and "Segreta" not in lst and "My address book" in lst
    csrf = get_csrf(lst)
    assert client.get(f"/admin/ab/{hidden.id}").status_code == 404
    # read only: sees, does not write
    page = client.get(f"/admin/ab/{ro.id}")
    assert page.status_code == 200 and "You can only view this address book" in page.text and "/peers/add" not in page.text
    assert client.post(f"/admin/ab/{ro.id}/peers/add", data={"rd_id": "555", "csrf": csrf}).status_code == 403
    assert client.post(f"/admin/ab/{ro.id}/tags/add", data={"name": "t", "csrf": csrf}).status_code == 403
    # read/write: contacts yes, assignments/deletion/renaming no
    assert client.post(f"/admin/ab/{rw.id}/peers/add", data={"rd_id": "555", "csrf": csrf}).status_code == 200
    assert client.post(f"/admin/ab/{rw.id}/rules/add", data={"target": f"u:{users['anna'].id}", "csrf": csrf}).status_code == 403
    assert client.post(f"/admin/ab/{rw.id}/delete", data={"csrf": csrf}).status_code == 403
    assert client.post(f"/admin/ab/{rw.id}", data={"name": "Mia", "csrf": csrf}).status_code == 403
    assert "Assegnazioni" not in client.get(f"/admin/ab/{rw.id}").text
    # only visible devices can be added; other users' devices are not prefilled
    page = client.get(f"/admin/ab/{rw.id}").text
    assert "pc-anna" not in page and "pc-luigi" in page
    client.post(f"/admin/ab/{rw.id}/peers/add", data={"rd_id": "333", "csrf": csrf})
    from app.models import AbPeer
    assert db.query(AbPeer).filter_by(rd_id="333").one().hostname == ""
    # personal address book: own yes, others' no
    me_id, anna_id = users["mario"].id, users["anna"].id
    assert client.get(f"/admin/ab/user/{me_id}").status_code == 200
    assert client.get(f"/admin/ab/user/{anna_id}").status_code == 404
    anna_book = db.query(AbBook).filter_by(personal=True, owner_id=anna_id).first()
    if anna_book:
        assert client.get(f"/admin/ab/{anna_book.id}").status_code == 404


def test_level_change_and_admin_sees_all(client, db):
    setup_world(db)
    admin_login(client, db, "boss")
    assert "pc-anna" in client.get("/admin/devices").text
    assert "segreto_anna" in client.get("/admin/log").text
    mario = db.query(User).filter_by(username="mario").one()
    csrf = get_csrf(client.get(f"/admin/users/{mario.id}").text)
    client.post(f"/admin/users/{mario.id}", data={"is_admin": "1", "active": "1", "email": "mario@example.com", "csrf": csrf})
    db.expire_all()
    assert db.get(User, mario.id).is_admin


def _vis_world(db, share=True, unassigned=False):
    from app.models import GroupInclude
    from app.visibility import can_see_device
    tecnici = Group(name="tecnici", sees_unassigned=unassigned)
    a = Group(name="clienteA", share_member_devices=share)
    db.add_all([tecnici, a])
    db.commit()
    db.add(GroupInclude(group_id=a.id, included_group_id=tecnici.id))
    db.commit()
    red = make_user(db, "red", admin=False, group_id=tecnici.id)
    cli = make_user(db, "cliente_u", admin=False, group_id=a.id)
    devs = dict(
        dev_a=Device(rd_id="1", hostname="a", group_id=a.id),
        pc_red=Device(rd_id="2", hostname="r", user_id=red.id),
        pc_cli=Device(rd_id="3", hostname="c", user_id=cli.id),
        orphan=Device(rd_id="4", hostname="o"),
    )
    db.add_all(devs.values())
    db.commit()
    return red, cli, devs, tecnici, a


def test_included_technicians_see_client_devices_but_not_vice_versa(db):
    from app.visibility import can_see_device, visible_devices_stmt
    red, cli, d, _, _ = _vis_world(db)
    assert can_see_device(red, d["dev_a"]) and can_see_device(red, d["pc_cli"])
    assert not can_see_device(cli, d["pc_red"])
    assert {x.rd_id for x in db.scalars(visible_devices_stmt(red))} == {"1", "2", "3"}
    assert {x.rd_id for x in db.scalars(visible_devices_stmt(cli))} == {"1", "3"}


def test_member_devices_hidden_when_sharing_off(db):
    from app.models import UserGroup
    from app.visibility import can_see_device
    red, cli, d, _, a = _vis_world(db, share=False)
    db.add(UserGroup(user_id=red.id, group_id=a.id))   # red joins clienteA directly
    db.commit()
    assert not can_see_device(cli, d["pc_red"]) and can_see_device(cli, d["dev_a"])
    assert not can_see_device(red, d["pc_cli"])


def test_unassigned_visible_only_with_option(db):
    from app.visibility import can_see_device, visible_ids_stmt
    red, cli, d, _, _ = _vis_world(db)
    assert not can_see_device(red, d["orphan"]) and not can_see_device(cli, d["orphan"])
    nobody = make_user(db, "nobody", admin=False)
    assert not can_see_device(nobody, d["orphan"])
    boss = make_user(db, "boss")
    assert can_see_device(boss, d["orphan"])


def test_unassigned_visible_to_group_with_option(db):
    from app.visibility import can_see_device, visible_ids_stmt
    red, cli, d, _, _ = _vis_world(db, unassigned=True)
    assert can_see_device(red, d["orphan"]) and "4" in set(db.scalars(visible_ids_stmt(red)))
    # the option counts on direct groups only: clienteA does not have it
    assert not can_see_device(cli, d["orphan"])
