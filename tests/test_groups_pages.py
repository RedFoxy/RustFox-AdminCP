"""Admin pages for groups, and the device, user and address book lists grouped by group."""
import html
import re

from app.models import AdminLog, Device, Group, GroupInclude, User, UserGroup
from app import groups as grp
from conftest import admin_login, get_csrf, make_user


def mk_group(db, name, **kw):
    g = Group(name=name, **kw)
    db.add(g)
    db.commit()
    return g


def admin(client, db):
    make_user(db, "boss")
    admin_login(client, db, "boss")
    return get_csrf(client.get("/admin/").text)


def headings(page):
    """The text of every h2 of the page, without counts."""
    return [html.unescape(re.sub(r"<[^>]*>|\(\d+\)", "", h)).strip() for h in re.findall(r"<h2[^>]*>(.*?)</h2>", page, re.S)]


def test_non_admin_cannot_touch_groups(client, db):
    g = mk_group(db, "Tecnici")
    make_user(db, "boss")
    mario = make_user(db, "mario", admin=False, group_id=g.id)
    dev = Device(rd_id="111", user_id=mario.id)
    db.add(dev)
    db.commit()
    admin_login(client, db, "mario")
    csrf = get_csrf(client.get("/admin/").text)
    r = client.get(f"/admin/groups/{g.id}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/?m=forbidden"
    for url, data in (("/admin/groups/new", {"name": "Nuovo"}), (f"/admin/groups/{g.id}/members", {"users": [mario.id]}),
                      (f"/admin/groups/{g.id}/includes", {"included": [g.id]}),
                      (f"/admin/groups/{g.id}/options", {"share_member_devices": "1", "sees_unassigned": "1"}),
                      (f"/admin/groups/{g.id}/delete", {})):
        assert client.post(url, data={**data, "csrf": csrf}).status_code == 403, url
    client.post(f"/admin/devices/{dev.id}", data={"alias": "x", "group_id": str(g.id), "csrf": csrf})
    db.expire_all()
    assert db.get(Device, dev.id).group_id is None
    assert db.query(Group).count() == 1 and db.query(UserGroup).count() == 1
    assert not db.get(Group, g.id).share_member_devices and not db.get(Group, g.id).sees_unassigned


def test_user_form_saves_several_groups_and_primary(client, db):
    a, b, c = (mk_group(db, n) for n in ("a", "b", "c"))
    csrf = admin(client, db)
    u = make_user(db, "red", admin=False)
    r = client.post(f"/admin/users/{u.id}", data={"groups": [str(a.id), str(b.id)], "primary_group_id": str(b.id),
                                                  "email": "red@example.com", "active": "1", "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    u = db.get(User, u.id)
    assert grp.direct_group_ids(db, u) == {a.id, b.id} and u.primary_group_id == b.id
    assert db.query(AdminLog).filter_by(action="user_edit").count() == 1
    page = client.get(f"/admin/users/{u.id}").text
    assert 'name="groups"' in page and 'name="primary_group_id"' in page and 'name="group_id"' not in page
    # a primary group outside the selection falls back to the first one
    client.post(f"/admin/users/{u.id}", data={"groups": [str(a.id)], "primary_group_id": str(c.id), "email": "red@example.com", "active": "1", "csrf": csrf})
    db.expire_all()
    assert db.get(User, u.id).primary_group_id == a.id


def test_user_create_with_groups(client, db):
    a, b = mk_group(db, "a"), mk_group(db, "b")
    csrf = admin(client, db)
    r = client.post("/admin/users/new", data={"username": "nuovo", "email": "n@example.com", "password": "a very long password 1",
                                              "groups": [str(a.id), str(b.id)], "primary_group_id": str(b.id),
                                              "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    u = db.query(User).filter_by(username="nuovo").one()
    assert grp.direct_group_ids(db, u) == {a.id, b.id} and u.primary_group_id == b.id


def test_bad_ids_are_a_400_not_a_crash(client, db):
    g = mk_group(db, "a")
    csrf = admin(client, db)
    u = make_user(db, "red", admin=False)
    for url, data in ((f"/admin/users/{u.id}", {"groups": ["999"], "active": "1"}),
                      (f"/admin/users/{u.id}", {"groups": ["x"], "active": "1"}),
                      ("/admin/users/new", {"username": "n2", "email": "n2@example.com", "password": "a very long password 1", "groups": ["999"]}),
                      (f"/admin/groups/{g.id}/members", {"users": ["999"]}),
                      (f"/admin/groups/{g.id}/members", {"users": ["abc"]}),
                      (f"/admin/groups/{g.id}/includes", {"included": ["999"]})):
        r = client.post(url, data={**data, "csrf": csrf})
        assert r.status_code == 400, (url, data)
    assert db.query(UserGroup).count() == 0 and db.query(GroupInclude).count() == 0
    assert db.query(User).filter_by(username="n2").count() == 0


def test_members_includes_options_routes_and_audit(client, db):
    tecnici, a = mk_group(db, "Tecnici 1"), mk_group(db, "Cliente A")
    csrf = admin(client, db)
    red, blue = make_user(db, "red", admin=False), make_user(db, "blue", admin=False)
    assert client.post(f"/admin/groups/{a.id}/members", data={"users": [str(red.id), str(blue.id)], "csrf": csrf},
                       follow_redirects=False).status_code == 303
    db.expire_all()
    assert grp.direct_group_ids(db, red) == {a.id} and db.get(User, red.id).primary_group_id == a.id
    client.post(f"/admin/groups/{a.id}/members", data={"users": [str(blue.id)], "csrf": csrf})
    db.expire_all()
    assert grp.direct_group_ids(db, red) == set() and db.get(User, red.id).primary_group_id is None
    client.post(f"/admin/groups/{a.id}/includes", data={"included": [str(tecnici.id)], "csrf": csrf})
    assert grp.included_ids(db, a.id) == {tecnici.id}
    client.post(f"/admin/groups/{a.id}/options", data={"share_member_devices": "1", "csrf": csrf})
    db.expire_all()
    g = db.get(Group, a.id)
    assert g.share_member_devices and not g.sees_unassigned
    client.post(f"/admin/groups/{a.id}/options", data={"sees_unassigned": "1", "csrf": csrf})
    db.expire_all()
    g = db.get(Group, a.id)
    assert not g.share_member_devices and g.sees_unassigned
    actions = [x.action for x in db.query(AdminLog).order_by(AdminLog.id)]
    assert actions.count("group_members") == 2 and "group_includes" in actions and actions.count("group_options") == 2
    page = client.get(f"/admin/groups/{a.id}")
    assert page.status_code == 200 and "Tecnici 1" in page.text and "blue" in page.text
    assert client.get("/admin/groups/9999").status_code == 404


def test_includes_rejected_with_message(client, db):
    tecnici, a, b = (mk_group(db, n) for n in ("Tecnici 1", "Cliente A", "Cliente B"))
    db.add(GroupInclude(group_id=a.id, included_group_id=tecnici.id))
    db.commit()
    csrf = admin(client, db)
    r = client.post(f"/admin/groups/{tecnici.id}/includes", data={"included": [str(b.id)], "csrf": csrf})
    assert r.status_code == 400
    assert html.unescape(r.text).count(grp.inclusion_problem(db, tecnici.id, {b.id})) >= 1
    assert db.query(GroupInclude).count() == 1
    assert grp.included_ids(db, tecnici.id) == set()


def test_group_delete_route_repairs_primary(client, db):
    a, b = mk_group(db, "a"), mk_group(db, "b")
    aid, bid = a.id, b.id
    csrf = admin(client, db)
    u = make_user(db, "red", admin=False)
    grp.set_user_groups(db, u, {aid, bid}, primary_id=aid)
    db.commit()
    r = client.post(f"/admin/groups/{aid}/delete", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.query(Group).filter_by(id=aid).count() == 0
    assert db.get(User, u.id).primary_group_id == bid


def test_groups_list_counts_direct_members(client, db):
    a, b = mk_group(db, "Cliente A"), mk_group(db, "Tecnici 1")
    csrf = admin(client, db)
    red = make_user(db, "red", admin=False)
    grp.set_user_groups(db, red, {a.id, b.id}, primary_id=a.id)
    db.add(GroupInclude(group_id=a.id, included_group_id=b.id))
    db.commit()
    page = client.get("/admin/groups").text
    assert f"/admin/groups/{a.id}" in page and "Tecnici 1" in page


def setup_devices(db):
    a, t = mk_group(db, "Cliente A"), mk_group(db, "Tecnici 1")
    red = make_user(db, "red", admin=False)
    grp.set_user_groups(db, red, {t.id}, primary_id=t.id)
    db.add_all([Device(rd_id="1", hostname="pc-a", group_id=a.id), Device(rd_id="2", hostname="pc-t", group_id=t.id),
                Device(rd_id="3", hostname="pc-red", user_id=red.id), Device(rd_id="4", hostname="pc-new")])
    db.commit()
    return a, t, red


def test_devices_page_grouped_with_unassigned_last(client, db):
    a, t, red = setup_devices(db)
    admin(client, db)
    page = client.get("/admin/devices").text
    assert headings(page) == ["Cliente A", "Tecnici 1", "Personal devices", "Not assigned"]
    assert "pc-a" in page and "pc-new" in page
    only = client.get("/admin/devices?g=unassigned").text
    assert "pc-new" in only and "pc-a" not in only and "pc-red" not in only
    assert headings(only) == ["Not assigned"]
    personal = client.get("/admin/devices?g=personal").text
    assert "pc-red" in personal and "pc-new" not in personal and ">red<" in personal
    one = client.get(f"/admin/devices?g={t.id}").text
    assert headings(one) == ["Tecnici 1"] and "pc-t" in one and "pc-a" not in one
    assert client.get("/admin/devices?g=abc").status_code == 200   # unknown filter: same as all


def test_devices_page_for_a_user_shows_only_what_they_see(client, db):
    a, t, red = setup_devices(db)
    make_user(db, "boss")
    admin_login(client, db, "red")
    page = client.get("/admin/devices").text
    assert headings(page) == ["Tecnici 1", "Personal devices"]
    assert "pc-new" not in page and "pc-a" not in page
    t.sees_unassigned = True
    db.commit()
    assert headings(client.get("/admin/devices").text) == ["Tecnici 1", "Personal devices", "Not assigned"]


def test_users_page_grouped_by_primary_group(client, db):
    a, t = mk_group(db, "Cliente A"), mk_group(db, "Tecnici 1")
    admin(client, db)
    red, blue = make_user(db, "red", admin=False), make_user(db, "blue", admin=False)
    make_user(db, "green", admin=False)
    grp.set_user_groups(db, red, {a.id, t.id}, primary_id=t.id)
    grp.set_user_groups(db, blue, {a.id}, primary_id=a.id)
    db.commit()
    page = client.get("/admin/users").text
    assert headings(page) == ["Cliente A", "Tecnici 1", "Not assigned"]
    assert page.index("blue") < page.index(">red<") < page.index("green")
    only = client.get("/admin/users?g=unassigned").text
    assert "green" in only and "blue" not in only and headings(only) == ["Not assigned"]
    one = client.get(f"/admin/users?g={t.id}").text
    assert ">red<" in one and "blue" not in one


def test_ab_list_sections(client, db):
    from app import addressbook as ab
    from app.models import AbBook, AbRule
    tecnici, a = mk_group(db, "Tecnici 1"), mk_group(db, "Cliente A")
    db.add(GroupInclude(group_id=a.id, included_group_id=tecnici.id))
    red = make_user(db, "red", admin=False)
    make_user(db, "boss")
    grp.set_user_groups(db, red, {tecnici.id}, primary_id=tecnici.id)
    b_a, b_direct, b_other = (AbBook(guid=ab.new_guid(), name=n, personal=False) for n in ("Rubrica A", "Diretta", "Altra"))
    db.add_all([b_a, b_direct, b_other])
    db.flush()
    db.add_all([AbRule(book_id=b_a.id, group_id=a.id, rule=1), AbRule(book_id=b_direct.id, user_id=red.id, rule=2)])
    db.commit()
    admin_login(client, db, "red")
    page = client.get("/admin/ab").text
    assert headings(page) == ["Personal", "Cliente A", "Shared with me"]
    assert page.index("Rubrica A") < page.index("Diretta") and "Altra" not in page
    assert headings(client.get("/admin/ab?s=direct").text) == ["Shared with me"]
    only = client.get(f"/admin/ab?s=g{a.id}").text
    assert headings(only) == ["Cliente A"] and "Diretta" not in only
    assert headings(client.get("/admin/ab?s=personal").text) == ["Personal"]


def test_device_save_rejects_unknown_user_or_group(client, db):
    g = mk_group(db, "Cliente A")
    csrf = admin(client, db)
    red = make_user(db, "red", admin=False)
    dev = Device(rd_id="1", hostname="pc", group_id=g.id, user_id=red.id)
    db.add(dev)
    db.commit()
    for data in ({"group_id": "999"}, {"user_id": "999"}, {"group_id": "x"}):
        r = client.post(f"/admin/devices/{dev.id}", data={"alias": "new", **data, "csrf": csrf})
        assert r.status_code == 400 and "doesn't exist" in html.unescape(r.text), data
    db.expire_all()
    d = db.get(Device, dev.id)
    assert d.group_id == g.id and d.user_id == red.id and d.alias == ""
    # an empty value still unassigns
    assert client.post(f"/admin/devices/{dev.id}", data={"alias": "", "csrf": csrf}, follow_redirects=False).status_code == 303
    db.expire_all()
    assert db.get(Device, dev.id).group_id is None


def test_list_filters_ignore_odd_digits(client, db):
    setup_devices(db)
    admin(client, db)
    for url in ("/admin/devices?g=²", "/admin/devices?g=٣", "/admin/users?g=²", "/admin/devices?g=" + "9" * 40,
                "/admin/users?g=" + "9" * 40):
        assert client.get(url).status_code == 200, url


def test_users_filter_with_no_match_says_so(client, db):
    mk_group(db, "vuoto")
    admin(client, db)
    g = db.query(Group).one()
    assert "No users here." in client.get(f"/admin/users?g={g.id}").text


def test_ab_list_sections_for_admin(client, db):
    from app import addressbook as ab
    from app.models import AbBook, AbRule
    a = mk_group(db, "Cliente A")
    make_user(db, "boss")
    b_a, b_free = (AbBook(guid=ab.new_guid(), name=n, personal=False) for n in ("Rubrica A", "Libera"))
    db.add_all([b_a, b_free])
    db.flush()
    db.add(AbRule(book_id=b_a.id, group_id=a.id, rule=1))
    db.commit()
    admin_login(client, db, "boss")
    page = client.get("/admin/ab").text
    assert headings(page) == ["Personal", "Cliente A", "Other shared address books", "Personal address books"]
    assert page.index("Rubrica A") < page.index("Libera") and 'action="/admin/ab/new"' in page


def test_huge_or_odd_ids_are_a_400(client, db):
    g = mk_group(db, "a")
    csrf = admin(client, db)
    for bad in ("99999999999999999999", "²", "-1", " 1"):
        for url, data in ((f"/admin/groups/{g.id}/members", {"users": [bad]}),
                          (f"/admin/groups/{g.id}/includes", {"included": [bad]})):
            r = client.post(url, data={**data, "csrf": csrf})
            assert r.status_code == 400, (url, bad)


def test_device_getting_its_first_owner_is_assigned(client, db, mail_on):
    import json
    from app.models import NotifyOutbox, NotifyRule
    csrf = admin(client, db)
    db.add(NotifyRule(group_id=None, event="device.assigned", email=True))
    red = make_user(db, "red", admin=False)
    dev = Device(rd_id="77", hostname="pc")
    db.add(dev)
    db.commit()
    assigned = lambda: db.query(NotifyOutbox).filter_by(event="device.assigned").all()
    client.post(f"/admin/devices/{dev.id}", data={"csrf": csrf, "user_id": str(red.id)})
    [row] = assigned()
    assert json.loads(row.payload)["user"] == "red" and json.loads(row.payload)["rd_id"] == "77"
    client.post(f"/admin/devices/{dev.id}", data={"csrf": csrf, "user_id": str(red.id), "alias": "x"})
    assert len(assigned()) == 1   # same owner, no group: nothing new


def test_device_page_names_the_empty_group_choice(client, db):
    csrf = admin(client, db)
    dev = Device(rd_id="78", hostname="pc")
    db.add(dev)
    db.commit()
    assert "None (personal device)" in client.get(f"/admin/devices/{dev.id}").text


def test_group_page_name_form_comes_back_to_the_group(client, db):
    g = mk_group(db, "a")
    csrf = admin(client, db)
    assert 'name="back" value="group"' in client.get(f"/admin/groups/{g.id}").text
    r = client.post(f"/admin/groups/{g.id}", data={"csrf": csrf, "name": "b", "back": "group"}, follow_redirects=False)
    assert r.headers["location"] == f"/admin/groups/{g.id}?m=saved"
    r = client.post(f"/admin/groups/{g.id}", data={"csrf": csrf, "name": "c"}, follow_redirects=False)
    assert r.headers["location"] == "/admin/groups?m=saved"   # the list edits in place
