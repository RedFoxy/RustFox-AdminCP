"""The Notifications panel, the notifications of a group, announcements and group deletion."""
import html
import json

from app import config, notify_rules, notify_send, settings_store
from app.db import utcnow
from app.models import (Group, GroupInclude, NotifyOutbox, NotifyRule, User, UserGroup, UserNotifyOptout, AdminLog)
from conftest import admin_login, get_csrf, make_user

TOKEN = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
MAIL = {"smtp_host": "smtp.example.com", "smtp_from": "RustFox <noreply@example.com>"}


def admin(client, db):
    make_user(db, "boss")
    admin_login(client, db, "boss")
    return get_csrf(client.get("/admin/").text)


def mk_group(db, name, **kw):
    g = Group(name=name, **kw)
    db.add(g)
    db.commit()
    return g


def tg(db, chat="-100"):
    settings_store.put_value(db, notify_rules.TELEGRAM_TOKEN, TOKEN)
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, chat)
    db.commit()


def test_only_admins_reach_notification_pages(client, db):
    g = mk_group(db, "Tecnici")
    make_user(db, "mario", admin=False, group_id=g.id)
    admin_login(client, db, "mario")
    csrf = get_csrf(client.get("/admin/").text)
    r = client.get("/admin/notifications", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/?m=forbidden"
    for url in ("telegram", "email", "rules", "test", "broadcast"):
        assert client.post(f"/admin/notifications/{url}", data={"csrf": csrf}).status_code == 403, url
    assert client.post(f"/admin/groups/{g.id}/notifications", data={"csrf": csrf}).status_code == 403


def test_token_never_rendered_and_kept_when_blank(client, db):
    csrf = admin(client, db)
    r = client.post("/admin/notifications/telegram", data={"csrf": csrf, "token": TOKEN, "chat": "-1001"},
                    follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/admin/notifications").text
    assert TOKEN not in page and "AAAAAAAA" not in page and "-1001" in page
    client.post("/admin/notifications/telegram", data={"csrf": csrf, "token": "", "chat": "@canale"})
    db.expire_all()
    assert settings_store.get_value(db, notify_rules.TELEGRAM_TOKEN) == TOKEN
    assert settings_store.get_value(db, notify_rules.TELEGRAM_CHAT) == "@canale"
    assert not any(TOKEN in (a.detail or "") for a in db.query(AdminLog))
    client.post("/admin/notifications/telegram", data={"csrf": csrf, "token": "", "chat": "@canale",
                                                       "clear_token": "1"})
    db.expire_all()
    assert settings_store.get_value(db, notify_rules.TELEGRAM_TOKEN) == ""


def test_invalid_chat_id_rejected(client, db):
    csrf = admin(client, db)
    r = client.post("/admin/notifications/telegram", data={"csrf": csrf, "token": "", "chat": "abc def"})
    assert r.status_code == 400
    assert settings_store.get_value(db, notify_rules.TELEGRAM_CHAT) == ""
    g = mk_group(db, "T")
    r = client.post(f"/admin/groups/{g.id}/notifications", data={"csrf": csrf, "telegram_chat": "x y",
                                                                 "notify_server": "off", "notify_device": "off"})
    assert r.status_code == 400
    assert client.post("/admin/notifications/email", data={"csrf": csrf, "interval": "7"}).status_code == 400
    assert client.post("/admin/notifications/email", data={"csrf": csrf, "interval": "360"},
                       follow_redirects=False).status_code == 303
    assert settings_store.get_value(db, notify_send.EMAIL_INTERVAL) == "360"


def test_general_rules_saved(client, db):
    csrf = admin(client, db)
    config.apply_overrides(MAIL)
    r = client.post("/admin/notifications/rules", data={
        "csrf": csrf, "r.device.alarm.email": "1", "r.device.alarm.forced": "1",
        "r.security.ip_blocked.telegram": "1"}, follow_redirects=False)
    assert r.status_code == 303
    rules = {x.event: x for x in db.query(NotifyRule).filter(NotifyRule.group_id.is_(None))}
    assert rules["device.alarm"].email and rules["device.alarm"].forced and not rules["device.alarm"].telegram
    assert rules["security.ip_blocked"].telegram
    page = client.get("/admin/notifications").text
    import re
    box = re.search(r'<input[^>]*name="r\.device\.alarm\.email"[^>]*>', page).group(0)
    other = re.search(r'<input[^>]*name="r\.device\.new\.email"[^>]*>', page).group(0)
    assert "checked" in box and "checked" not in other


def test_email_boxes_disabled_when_mail_not_configured(client, db):
    csrf = admin(client, db)
    config.apply_overrides(MAIL)
    client.post("/admin/notifications/rules", data={"csrf": csrf, "r.device.alarm.email": "1"})
    config.apply_overrides({"smtp_host": "", "smtp_from": ""})
    page = client.get("/admin/notifications").text
    assert "/admin/settings" in page and 'name="r.device.alarm.email"' in page and "disabled" in page
    client.post("/admin/notifications/rules", data={"csrf": csrf, "r.device.alarm.telegram": "1"})
    db.expire_all()
    rule = db.query(NotifyRule).filter_by(group_id=None, event="device.alarm").one()
    assert rule.email and rule.telegram   # the disabled box doesn't wipe the stored value


def test_group_rules_saved_and_custom_tables_hidden_when_general(client, db):
    csrf = admin(client, db)
    config.apply_overrides(MAIL)
    g = mk_group(db, "Tecnici")
    page = client.get(f"/admin/groups/{g.id}").text
    assert "r.device.alarm.email" not in page
    r = client.post(f"/admin/groups/{g.id}/notifications", data={
        "csrf": csrf, "telegram_chat": "-555", "notify_server": "general", "notify_device": "custom",
        "r.device.alarm.email": "1", "r.device.alarm.telegram": "1"}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    g = db.get(Group, g.id)
    assert (g.telegram_chat, g.notify_server, g.notify_device) == ("-555", "general", "custom")
    rule = db.query(NotifyRule).filter_by(group_id=g.id, event="device.alarm").one()
    assert rule.email and rule.telegram and not rule.forced
    page = client.get(f"/admin/groups/{g.id}").text
    assert "r.device.alarm.email" in page and "r.security.ip_blocked.email" not in page
    # back to general: the stored custom rules stay, the table disappears
    client.post(f"/admin/groups/{g.id}/notifications", data={"csrf": csrf, "telegram_chat": "",
                                                             "notify_server": "off", "notify_device": "general"})
    assert "r.device.alarm.email" not in client.get(f"/admin/groups/{g.id}").text
    assert db.query(NotifyRule).filter_by(group_id=g.id).count() == 1
    assert client.post(f"/admin/groups/{g.id}/notifications", data={
        "csrf": csrf, "notify_server": "bogus", "notify_device": "off"}).status_code == 400


def test_broadcast_queues_one_email_per_person_and_one_message_per_chat(client, db, monkeypatch):
    csrf = admin(client, db)
    config.apply_overrides(MAIL)
    tg(db, "-100")
    a, b, empty = mk_group(db, "A", telegram_chat="-1"), mk_group(db, "B", telegram_chat="-1"), mk_group(db, "C")
    both = make_user(db, "both", admin=False)
    only_b = make_user(db, "onlyb", admin=False)
    off = make_user(db, "off", admin=False)
    off.active = False
    noemail = make_user(db, "noemail", admin=False)
    noemail.email = ""
    for u, gs in ((both, (a, b)), (only_b, (b,)), (off, (a,)), (noemail, (a,))):
        for g in gs:
            db.add(UserGroup(user_id=u.id, group_id=g.id))
    db.commit()
    woke = []
    monkeypatch.setattr("app.admin_notify.wake", lambda: woke.append(1))
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "Maintenance <b>", "body": "Tonight & tomorrow", "channel": "both",
        "target": [str(a.id), str(b.id), str(empty.id)]}, follow_redirects=False)
    assert r.status_code == 303 and woke
    rows = db.query(NotifyOutbox).all()
    assert all(x.priority and x.event == "admin.announcement" and x.status == "pending" for x in rows)
    emails = sorted(x.target for x in rows if x.channel == "email")
    assert emails == sorted([str(both.id), str(only_b.id)])
    chats = sorted(x.target for x in rows if x.channel == "telegram")
    assert chats == ["-1", "-100"]   # A and B share a chat; C has none: the general chat
    assert json.loads(rows[0].payload)["subject"] == "Maintenance <b>"
    log = db.query(AdminLog).filter_by(action="notify_broadcast").one()
    assert "Maintenance" in log.detail and "tomorrow" not in log.detail


def test_broadcast_all_and_no_token(client, db):
    csrf = admin(client, db)
    config.apply_overrides(MAIL)
    mk_group(db, "A")
    make_user(db, "x", admin=False)
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "S", "body": "B", "channel": "both", "target": "all"}, follow_redirects=False)
    assert r.status_code == 303
    rows = db.query(NotifyOutbox).all()
    assert {x.channel for x in rows} == {"email"} and len(rows) == 2   # boss and x, no token: no Telegram
    tg(db, "-100")
    client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "S2", "body": "B", "channel": "telegram", "target": "all"})
    assert [x.target for x in db.query(NotifyOutbox).filter_by(channel="telegram")] == ["-100"]
    bad = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "", "body": "B", "channel": "email", "target": "all"})
    assert bad.status_code == 400


def test_announcement_rendering(db):
    from app import notify_format
    row = NotifyOutbox(event="admin.announcement", channel="email", target="1", priority=True,
                       payload=json.dumps({"subject": "Hi <b>", "body": "Line & more"}))
    tgrow = NotifyOutbox(event="admin.announcement", channel="telegram", target="-1", priority=True,
                         payload=json.dumps({"subject": "Hi <b>", "body": "Line & more"}))
    assert notify_format.digest([row], "it") == ("Hi <b>", "Line & more\n")
    [(text, rows)] = notify_format.telegram_messages([tgrow], "it")
    assert text == "<b>Hi &lt;b&gt;</b>\n\nLine &amp; more" and rows == [tgrow]


def test_test_button_reports_telegram_error_in_plain_words(client, db, monkeypatch):
    csrf = admin(client, db)
    tg(db, "-100")
    g = mk_group(db, "A", telegram_chat="-7")
    sent = []

    def fake(token, chat, text):
        sent.append(chat)
        raise notify_send.TelegramError("Telegram refused the message (HTTP 400): Bad Request: chat not found")
    monkeypatch.setattr(notify_send, "telegram_send", fake)
    r = client.post("/admin/notifications/test", data={"csrf": csrf, "chat": "general"})
    assert "chat not found" in r.text and TOKEN not in r.text and sent == ["-100"]
    client.post("/admin/notifications/test", data={"csrf": csrf, "chat": str(g.id)})
    assert sent == ["-100", "-7"]
    monkeypatch.setattr(notify_send, "telegram_send", lambda token, chat, text: None)
    assert "Test message sent" in client.post("/admin/notifications/test", data={"csrf": csrf, "chat": "general"}).text


def test_overview_lists_groups(client, db):
    admin(client, db)
    g = mk_group(db, "Tecnici", notify_device="custom", telegram_chat="-9")
    page = client.get("/admin/notifications").text
    assert f"/admin/groups/{g.id}" in page and "Tecnici" in page and "-9" in page


def test_notify_all_only_for_admins(client, db):
    csrf = admin(client, db)
    user = make_user(db, "mario", admin=False)
    other = make_user(db, "ada")
    base = {"csrf": csrf, "display_name": "", "email": "x@example.com", "note": "", "active": "1", "language": ""}
    client.post(f"/admin/users/{user.id}", data={**base, "notify_all": "1"})
    client.post(f"/admin/users/{other.id}", data={**base, "email": "ada@example.com", "is_admin": "1",
                                                  "notify_all": "1"})
    db.expire_all()
    assert not db.get(User, user.id).notify_all and db.get(User, other.id).notify_all


def test_deleting_group_with_rules_members_includes_and_queue_rows(client, db):
    csrf = admin(client, db)
    g, other = mk_group(db, "G"), mk_group(db, "Other")
    u = make_user(db, "mario", admin=False, group_id=g.id)
    db.add_all([NotifyRule(group_id=g.id, event="device.alarm", email=True),
                UserNotifyOptout(user_id=u.id, event="device.alarm", via_group_id=g.id, target_group_id=g.id),
                GroupInclude(group_id=other.id, included_group_id=g.id),
                NotifyOutbox(event="device.alarm", channel="email", target=str(u.id), via_group_id=g.id,
                             target_group_id=g.id, created_at=utcnow(), payload="{}")])
    db.commit()
    gid = g.id
    r = client.post(f"/admin/groups/{gid}/delete", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.get(Group, gid) is None and db.query(NotifyRule).count() == 0
    assert db.query(UserNotifyOptout).count() == 0 and db.query(GroupInclude).count() == 0
    row = db.query(NotifyOutbox).one()
    assert row.via_group_id is None and row.target_group_id is None


def test_test_button_generic_exception_never_shows_token(client, db, monkeypatch):
    csrf = admin(client, db)
    tg(db, "-100")

    def boom(token, chat, text):
        raise RuntimeError(f"failed with {token}")
    monkeypatch.setattr(notify_send, "telegram_send", boom)
    r = client.post("/admin/notifications/test", data={"csrf": csrf, "chat": "general"})
    assert r.status_code == 200 and TOKEN not in r.text and "AAAAAAAA" not in r.text
    assert db.query(AdminLog).filter_by(action="notify_test", detail="chat=-100").count() == 1


def test_broadcast_both_without_mail_warns(client, db):
    csrf = admin(client, db)
    config.apply_overrides({"smtp_host": "", "smtp_from": ""})
    tg(db, "-100")
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "S", "body": "B", "channel": "both", "target": "all"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("m=broadcast_no_email")
    assert "no email was sent" in client.get(r.headers["location"]).text


def test_announcement_goes_out_on_the_first_round(client, db, monkeypatch):
    csrf = admin(client, db)
    config.apply_overrides(MAIL)
    tg(db, "-100")
    a = mk_group(db, "A", telegram_chat="-1")
    u = make_user(db, "mario", admin=False)
    db.add(UserGroup(user_id=u.id, group_id=a.id))
    db.add(UserNotifyOptout(user_id=u.id, event="admin.announcement", via_group_id=a.id, target_group_id=None))
    db.commit()
    mails, chats = [], []
    monkeypatch.setattr(notify_send.mailer, "send", lambda to, subject, body, lang="en": mails.append((to, subject, body)))
    monkeypatch.setattr(notify_send, "telegram_send", lambda token, chat, text: chats.append((chat, text)))
    client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "Stop <now>", "body": "Tea & cake", "channel": "both", "target": str(a.id)})
    notify_send.run_once(utcnow())
    assert mails == [("mario@example.com", "Stop <now>", "Tea & cake\n")]
    assert chats == [("-1", "<b>Stop &lt;now&gt;</b>\n\nTea &amp; cake")]
    db.expire_all()
    assert {x.status for x in db.query(NotifyOutbox)} == {"sent"}


def test_test_button_with_an_odd_group_id_is_a_400(client, db):
    csrf = admin(client, db)
    tg(db, "-100")
    for bad in ("99999999999999999999", "²"):
        assert client.post("/admin/notifications/test", data={"csrf": csrf, "chat": bad}).status_code == 400


def test_test_message_in_the_site_language_and_audited_with_the_real_chat(client, db, monkeypatch):
    csrf = admin(client, db)
    tg(db, "-100")
    g = mk_group(db, "Tecnici", telegram_chat="-555")
    config.apply_overrides({"default_language": "it"})
    sent = []
    monkeypatch.setattr(notify_send, "telegram_send", lambda token, chat, text: sent.append((chat, text)))
    client.post("/admin/notifications/test", data={"csrf": csrf, "chat": str(g.id)})
    assert sent == [("-555", "RustFox AdminCP: messaggio di prova")]
    [entry] = db.query(AdminLog).filter_by(action="notify_test").all()
    assert entry.detail == "chat=-555" and TOKEN not in entry.detail


def test_broadcast_without_mail_uses_the_warning_banner(client, db):
    csrf = admin(client, db)
    config.apply_overrides({"smtp_host": "", "smtp_from": ""})
    tg(db, "-100")
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "S", "body": "B", "channel": "both", "target": "all"})
    assert '<div class="banner warn">' in r.text and '<div class="banner ok">' not in r.text


def test_broadcast_by_email_only_without_mail_says_so(client, db):
    csrf = admin(client, db)
    config.apply_overrides({"smtp_host": "", "smtp_from": ""})
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "S", "body": "B", "channel": "email", "target": "all"})
    assert r.status_code == 400 and "can't be sent by email" in html.unescape(r.text)
    assert db.query(NotifyOutbox).count() == 0


def test_broadcast_with_odd_group_ids_is_refused(client, db):
    csrf = admin(client, db)
    tg(db, "-100")
    r = client.post("/admin/notifications/broadcast", data={
        "csrf": csrf, "subject": "S", "body": "B", "channel": "telegram", "target": "99999999999999999999"})
    assert r.status_code == 400
