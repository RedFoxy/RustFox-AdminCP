"""Sending the queue: Telegram batches every minute, email digests at an interval, burst grouping."""
import asyncio
import json
import logging
from datetime import timedelta

import httpx
import pytest

from app import config, events, notify_format, notify_rules, notify_send, settings_store
from app.db import utcnow
from app.mailer import MailError
from app.models import Group, NotifyOutbox
from conftest import make_user

TOKEN = "123456789:AAH-secret_token-XYZ"
REAL_NOTIFY_LOOP = notify_send.notify_loop   # conftest swaps it for a no-op in every test
MAIL = {"smtp_host": "smtp.example.com", "smtp_from": "RustFox <noreply@example.com>"}


def row(event, ip=None, channel="telegram", target="-1", via=None, priority=False, created=None, **data):
    payload = {**data, **({"ip": ip} if ip else {}), "at": "2026-12-13T10:00:00Z"}
    return NotifyOutbox(event=event, created_at=created or utcnow(), payload=json.dumps(payload),
                        channel=channel, target=target, via_group_id=via, priority=priority,
                        status="pending", attempts=0)


def add(db, *rows):
    db.add_all(rows)
    db.commit()
    return rows


def queue(db, **filters):
    db.expire_all()
    return db.query(NotifyOutbox).filter_by(**filters).order_by(NotifyOutbox.id).all()


def set_telegram(db, chat="-1"):
    settings_store.put_value(db, notify_rules.TELEGRAM_TOKEN, TOKEN)
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, chat)
    db.commit()


@pytest.fixture
def sent_tg(monkeypatch):
    calls = []
    monkeypatch.setattr(notify_send, "telegram_send", lambda token, chat, text: calls.append((chat, text)))
    return calls


@pytest.fixture
def mails(monkeypatch):
    config.apply_overrides(MAIL)
    calls = []
    monkeypatch.setattr(notify_send.mailer, "send", lambda to, subject, body, lang="en": calls.append(
        (to, subject, body, lang)))
    return calls


def burst():
    rows = [row("security.bad_request", "1.5.5.1") for _ in range(10)]
    rows += [row("user.login_failed", "1.1.2.3", username="mario") for _ in range(50)]
    rows += [row("user.login_failed", "64.10.128.1") for _ in range(25)]
    rows += [row("user.login_failed", "128.2.2.10") for _ in range(5)]
    rows += [row("user.login_failed", f"10.0.0.{i}") for i in range(9)]
    return rows


# ---------------------------------------------------------------- formatting

def test_burst_grouped_by_type_and_ip_top10():
    blocks = notify_format.summarize(burst(), "en")
    assert len(blocks) == 2
    first, second = blocks
    assert first.startswith("<b>Failed sign-in by a user</b>")   # catalog order, not arrival order
    assert "1.1.2.3 (50)" in first and "and 2 more addresses" in first
    assert first.index("1.1.2.3 (50)") < first.index("64.10.128.1 (25)") < first.index("128.2.2.10 (5)")
    assert first.count("•") == 10
    assert "Malformed request or invalid token" in second and "1.5.5.1 (10)" in second
    assert "more addresses" not in second
    it = notify_format.summarize(burst(), "it")[0]
    assert "e altri 2 indirizzi" in it and "Failed sign-in by a user" not in it


def test_failed_logins_count_by_ip_and_list_users_separately():
    rows = [row("user.login_failed", "1.1.1.1", username="mario") for _ in range(3)]
    rows += [row("user.login_failed", "2.2.2.2", username="mario") for _ in range(2)]
    rows += [row("user.login_failed", "2.2.2.2", username="luca") for _ in range(4)]
    rows += [row("user.login_failed", f"9.9.9.{i}", username=f"u{i}") for i in range(10)]
    [block] = notify_format.summarize(rows, "en")
    assert "• 1.1.1.1 (3)" in block and "• 2.2.2.2 (6)" in block and "mario)" not in block.split("Users:")[0]
    assert "and 2 more addresses" in block    # 12 addresses, 10 listed
    users = block.splitlines()[-1]
    assert users.startswith("Users: mario (5), luca (4), ") and users.endswith("and 2 more")   # 12 users, 10 listed
    assert notify_format.summarize(rows, "it")[0].splitlines()[-1].startswith("Utenti: mario (5), luca (4)")
    unknown = [row("security.login_failed_unknown", "3.3.3.3", username="m***o") for _ in range(2)]
    assert notify_format.summarize(unknown, "en", html=False)[0].splitlines()[-1] == "Users: m***o (2)"
    evil = [row("user.locked", "4.4.4.4", username="<b>&")]
    assert "Users: &lt;b&gt;&amp; (1)" in notify_format.summarize(evil, "en")[0]
    assert "Users" not in notify_format.summarize([row("security.bad_request", "5.5.5.5")], "en")[0]


@pytest.mark.parametrize("lang", ["it", "es", "fr"])
def test_every_failure_reason_is_translated(lang):
    """No reason label stays in English in a translated notification."""
    for code, english in notify_format.REASON_LABELS.items():
        text = "\n".join(notify_format.summarize([row("clients.official_failed", reason=code)], lang, html=False))
        assert english not in text, (lang, code)


def test_failure_reasons_are_translated_in_the_message_language(db):
    rows = [row("clients.official_failed", reason="github_unreachable", detail="ConnectError"),
            row("clients.official_failed", reason="github_invalid_data"),
            row("delivery.test_failed", mode="prefix", reason="test_status", detail="502"),
            row("notify.email_failed", reason="smtp_send_failed", detail="SMTPAuthenticationError"),
            row("clients.official_failed", reason="something_new")]
    for html in (True, False):
        text = "\n".join(notify_format.summarize(rows, "it", html=html))
        assert "GitHub non raggiungibile: ConnectError" in text
        assert "GitHub ha risposto con dati non validi" in text
        assert "La richiesta del file di prova non è riuscita: 502" in text
        assert "Il server di posta ha rifiutato o perso il messaggio: SMTPAuthenticationError" in text
        assert "Motivo sconosciuto (something_new)" in text
        for english in ("not reachable", "invalid data", "request failed", "mail server", "Unknown reason"):
            assert english not in text
    add(db, *rows)
    _subject, body = notify_format.digest(db.query(NotifyOutbox).all(), "it")
    assert "GitHub non raggiungibile: ConnectError" in body and "not reachable" not in body
    [(message, _covered)] = notify_format.telegram_messages(db.query(NotifyOutbox).all(), "it")
    assert "GitHub ha risposto con dati non validi" in message and "invalid data" not in message


def test_details_without_ip_are_capped_and_escaped():
    rows = [row("settings.changed", fields=["site_name"], by=f"admin{i}") for i in range(12)]
    rows.append(row("clients.uploaded", kind="<windows>", version="1.4 & co", file="a.exe"))
    settings, uploaded = notify_format.summarize(rows, "en")
    assert settings.count("•") == 10 and "and 2 more" in settings and "addresses" not in settings
    assert "&lt;windows&gt;" in uploaded and "1.4 &amp; co" in uploaded and "<windows>" not in uploaded
    plain = notify_format.summarize(rows, "en", html=False)[1]
    assert "<windows>" in plain and "<b>" not in plain


def test_same_detail_is_counted_once():
    rows = [row("clients.update_key_rotated") for _ in range(3)]
    [block] = notify_format.summarize(rows, "en")
    assert block.count("•") == 1 and "(3)" in block


def test_split_never_exceeds_4096_and_splits_between_blocks():
    blocks = [f"<b>Block {i}</b>\n" + "x" * 1000 for i in range(10)]
    msgs = notify_format.split_messages(blocks)
    assert len(msgs) > 1 and all(len(m) <= 4096 for m in msgs)
    joined = "\n\n".join(msgs)
    for b in blocks:   # every block whole, in exactly one message
        assert sum(m.count(b) for m in msgs) == 1 and b in joined
    huge = notify_format.split_messages(["<b>Big</b>\n" + "• &amp; line\n" * 600])
    assert len(huge) == 1 and len(huge[0]) <= 4096 and huge[0].endswith("…")
    assert "&am…" not in huge[0] and huge[0].count("<b>") == huge[0].count("</b>")
    assert notify_format.split_messages(["a", "b"], limit=10) == ["a\n\nb"]
    assert notify_format.split_messages([]) == []


def test_digest_headers_per_source_group(db):
    g = Group(name="Tecnici")
    db.add(g)
    db.commit()
    rows = [row("settings.changed", channel="email", target="1", fields=["x"]),
            row("device.new", "9.9.9.9", channel="email", target="1", via=g.id, rd_id="123456789", hostname="pc")]
    add(db, *rows)
    subject, body = notify_format.digest(rows, "it")
    assert "\n" not in subject and subject
    assert body.index("Tecnici") < body.index("Regole generali")
    assert "• 123456789 · pc · 9.9.9.9" in body and "<b>" not in body


def test_device_events_name_the_device_and_address_events_group_by_ip():
    rows = [row("device.connection", "1.2.3.4", rd_id="111222333") for _ in range(3)]
    rows += [row("device.new", "5.6.7.8", os="Windows", hostname="<pc>", rd_id="444")]
    rows += [row("device.alarm", rd_id="444", alarm_type=2, info="x")]
    rows += [row("security.ip_blocked", "1.2.3.4", minutes=60, long=False, attempts=10, reasons=["client"]),
             row("security.ip_blocked", "5.6.7.8", minutes=10080, long=True, attempts=12, reasons=["admin", "download"]), row("user.locked", username="mario")]
    new, alarm, conn, locked, blocked = notify_format.summarize(rows, "en")
    assert "• 444 · &lt;pc&gt; · Windows · 5.6.7.8" in new
    assert "• 444 · 2 · x" in alarm
    assert "• 111222333 · 1.2.3.4 (3)" in conn and "addresses" not in conn
    assert "• 1.2.3.4: banned for 1 hour after 10 failed attempts (RustDesk client sign-in)" in blocked
    assert ("• 5.6.7.8: long ban of 7 days (banned several times lately), after 12 failed attempts "
            "(panel sign-in, download code)") in blocked
    assert "• mario" in locked   # address event without an address: the details


def test_long_values_are_capped_so_blocks_never_need_cutting():
    rows = [row("settings.changed", fields=["x" * 5000], by=str(i)) for i in range(10)]
    [block] = notify_format.summarize(rows, "en")
    assert all(len(line) <= notify_format.LINE_MAX + 10 for line in block.splitlines())
    assert notify_format.split_messages([block]) == [block]


# ---------------------------------------------------------------- Telegram

def test_telegram_flush_one_message_per_chat_per_minute(db, sent_tg):
    set_telegram(db)
    t0 = utcnow()
    add(db, row("security.bad_request", "1.5.5.1"), row("security.bad_request", "1.5.5.1"),
        row("settings.changed", target="-2", fields=["a"]))
    notify_send.flush_telegram(db, t0)
    assert sorted(c[0] for c in sent_tg) == ["-1", "-2"]
    assert "1.5.5.1 (2)" in dict(sent_tg)["-1"]
    assert {r.status for r in queue(db)} == {"sent"}
    add(db, row("security.bad_request", "2.2.2.2"))
    notify_send.flush_telegram(db, t0 + timedelta(seconds=30))
    assert len(sent_tg) == 2 and queue(db, status="pending")
    notify_send.flush_telegram(db, t0 + timedelta(seconds=60))
    assert len(sent_tg) == 3 and not queue(db, status="pending")


def test_telegram_uses_the_default_language(db, sent_tg):
    config.apply_overrides({"default_language": "it"})
    set_telegram(db)
    add(db, row("security.bad_request", "1.5.5.1"))
    notify_send.flush_telegram(db, utcnow())
    assert "Richiesta malformata o token non valido" in sent_tg[0][1]


def test_telegram_without_token_leaves_rows_alone(db, sent_tg):
    settings_store.put_value(db, notify_rules.TELEGRAM_CHAT, "-1")
    db.commit()
    add(db, row("security.bad_request", "1.5.5.1"))
    notify_send.flush_telegram(db, utcnow())
    assert sent_tg == [] and [(r.status, r.attempts) for r in queue(db)] == [("pending", 0)]


def test_telegram_429_respects_retry_after(db, monkeypatch):
    set_telegram(db)
    calls = []

    def limited(token, chat, text):
        calls.append(chat)
        raise notify_send.TelegramError("Telegram is limiting the messages", retry_after=120)
    monkeypatch.setattr(notify_send, "telegram_send", limited)
    t0 = utcnow()
    add(db, row("security.bad_request", "1.5.5.1"))
    notify_send.flush_telegram(db, t0)
    [r] = queue(db)
    assert (r.status, r.attempts, r.next_try_at) == ("pending", 0, t0 + timedelta(seconds=120))
    notify_send.flush_telegram(db, t0 + timedelta(seconds=60))   # a minute later: still waiting
    assert len(calls) == 1
    monkeypatch.setattr(notify_send, "telegram_send", lambda *a: calls.append("ok"))
    notify_send.flush_telegram(db, t0 + timedelta(seconds=120))
    assert calls[-1] == "ok" and queue(db)[0].status == "sent"


def test_telegram_errors_retry_five_times_then_report_by_email(db, monkeypatch, mails):
    admin = make_user(db, "admin")
    admin.notify_all = True
    db.commit()
    set_telegram(db)
    monkeypatch.setattr(notify_send, "telegram_send",
                        lambda *a: (_ for _ in ()).throw(notify_send.TelegramError("network down")))
    t0 = utcnow()
    add(db, row("security.bad_request", "1.5.5.1"), row("settings.changed", fields=["a"]))
    for i in range(4):
        notify_send.flush_telegram(db, t0 + timedelta(seconds=60 * i))
        assert {(r.status, r.attempts) for r in queue(db, channel="telegram")} == {("pending", i + 1)}
    assert queue(db, event="notify.telegram_failed") == []
    notify_send.flush_telegram(db, t0 + timedelta(seconds=240))
    assert {r.status for r in queue(db, channel="telegram")} == {"failed"}
    [notice] = queue(db, event="notify.telegram_failed")   # one for the whole round
    assert notice.channel == "email" and notice.target == str(admin.id)
    assert TOKEN not in notice.payload


def test_telegram_error_never_contains_token(db, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    set_telegram(db)
    seen = []

    def handler(request):
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(200, json={"ok": True, "result": {}})
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)
    monkeypatch.setattr(notify_send, "_client", lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                                                     timeout=10))
    notify_send.telegram_send(TOKEN, "-1", "<b>hi</b>")
    body = json.loads(seen[0].content)
    assert seen[0].url.path == f"/bot{TOKEN}/sendMessage"
    assert body == {"chat_id": "-1", "text": "<b>hi</b>", "parse_mode": "HTML",
                    "disable_web_page_preview": True}
    with pytest.raises(notify_send.TelegramError) as exc:
        notify_send.telegram_send(TOKEN, "-1", "x")
    assert TOKEN not in str(exc.value) and exc.value.__suppress_context__
    add(db, row("security.bad_request", "1.5.5.1"))
    notify_send.flush_telegram(db, utcnow())
    assert queue(db)[0].attempts == 1
    assert "api.telegram.org" in caplog.text and TOKEN not in caplog.text


@pytest.mark.parametrize("transport, code, detail", [
    (lambda request: httpx.Response(400, json={"ok": False, "description": f"Bad Request: bot{TOKEN} chat not found"}),
     "telegram_refused", "400"),
    (lambda request: (_ for _ in ()).throw(httpx.ConnectError(f"no route to {request.url}", request=request)),
     "telegram_unreachable", "ConnectError"),
])
def test_telegram_failure_notice_is_code_and_detail_translated_without_prose(db, monkeypatch, mails,
                                                                              transport, code, detail):
    admin = make_user(db, "admin")
    admin.notify_all = True
    db.commit()
    set_telegram(db)
    monkeypatch.setattr(notify_send, "_client", lambda: httpx.Client(transport=httpx.MockTransport(transport),
                                                                     timeout=10))
    t0 = utcnow()
    add(db, row("security.bad_request", "1.5.5.1"))
    for i in range(5):
        notify_send.flush_telegram(db, t0 + timedelta(seconds=60 * i))
    [notice] = queue(db, event="notify.telegram_failed")
    payload = json.loads(notice.payload)
    assert (payload["reason"], payload["detail"]) == (code, detail)
    assert TOKEN not in notice.payload and "chat not found" not in notice.payload
    _subject, body = notify_format.digest([notice], "it")
    assert TOKEN not in body and "refused" not in body and "could not" not in body and "Bad Request" not in body
    assert ("Telegram ha rifiutato il messaggio: 400" if code == "telegram_refused"
            else "Telegram non è raggiungibile: ConnectError") in body


def test_telegram_http_errors_are_reported_without_token(monkeypatch):
    replies = iter([
        httpx.Response(429, json={"ok": False, "description": "Too Many Requests",
                                  "parameters": {"retry_after": 17}}),
        httpx.Response(400, json={"ok": False, "description": f"Bad Request: bot{TOKEN} chat not found"}),
        httpx.Response(502, text="<html>bad gateway</html>"),
    ])
    monkeypatch.setattr(notify_send, "_client", lambda: httpx.Client(
        transport=httpx.MockTransport(lambda request: next(replies)), timeout=10))
    with pytest.raises(notify_send.TelegramError) as exc:
        notify_send.telegram_send(TOKEN, "-1", "x")
    assert exc.value.retry_after == 17
    with pytest.raises(notify_send.TelegramError) as exc:
        notify_send.telegram_send(TOKEN, "-1", "x")
    assert exc.value.retry_after is None and "chat not found" in str(exc.value) and TOKEN not in str(exc.value)
    with pytest.raises(notify_send.TelegramError) as exc:
        notify_send.telegram_send(TOKEN, "-1", "x")
    assert "502" in str(exc.value)


# ---------------------------------------------------------------- email

def test_digest_per_user_with_group_headers_and_language(db, mails):
    g = Group(name="Tecnici")
    db.add(g)
    db.commit()
    mario = make_user(db, "mario", admin=False)
    mario.language = "it"
    anna = make_user(db, "anna", admin=False)
    db.commit()
    t0 = utcnow()
    add(db, row("device.new", "9.9.9.9", channel="email", target=str(mario.id), via=g.id, hostname="pc"),
        row("settings.changed", channel="email", target=str(mario.id), fields=["x"]),
        row("settings.changed", channel="email", target=str(anna.id), fields=["x"]))
    notify_send.flush_email(db, t0)
    got = {to: (subject, body, lang) for to, subject, body, lang in mails}
    assert set(got) == {"mario@example.com", "anna@example.com"}
    subject, body, lang = got["mario@example.com"]
    assert lang == "it" and "Tecnici" in body and "Regole generali" in body and "Nuovo dispositivo" in body
    assert got["anna@example.com"][2] == "en" and "General rules" in got["anna@example.com"][1]
    assert {r.status for r in queue(db)} == {"sent"} and all(r.sent_at for r in queue(db))
    add(db, row("settings.changed", channel="email", target=str(anna.id), fields=["y"]))
    notify_send.flush_email(db, t0 + timedelta(minutes=30))   # the default interval is 60 minutes
    assert len(mails) == 2
    settings_store.put_value(db, notify_send.EMAIL_INTERVAL, "15")
    db.commit()
    notify_send.flush_email(db, t0 + timedelta(minutes=30))
    assert len(mails) == 3


def test_email_not_configured_leaves_rows_pending(db, monkeypatch):
    calls = []
    monkeypatch.setattr(notify_send.mailer, "send", lambda *a, **k: calls.append(a))
    u = make_user(db, "anna", admin=False)
    add(db, row("settings.changed", channel="email", target=str(u.id), fields=["x"]))
    notify_send.flush_email(db, utcnow())
    assert calls == [] and [(r.status, r.attempts) for r in queue(db)] == [("pending", 0)]


def test_email_failures_retry_then_fail_once_per_cycle(db, monkeypatch, mails):
    def broken(*a, **k):
        raise MailError("sending failed: SMTPAuthenticationError: (535, b'5.7.8 user mario@example.com refused')")
    monkeypatch.setattr(notify_send.mailer, "send", broken)
    set_telegram(db)
    db.add(notify_rules.NotifyRule(group_id=None, event="notify.email_failed", telegram=True))
    db.commit()
    users = [make_user(db, n, admin=False) for n in ("anna", "bruno")]
    add(db, *[row("settings.changed", channel="email", target=str(u.id), fields=["x"]) for u in users])
    t0 = utcnow()
    for i in range(2):
        notify_send.flush_email(db, t0 + timedelta(minutes=60 * i))
        assert {(r.status, r.attempts) for r in queue(db, channel="email")} == {("pending", i + 1)}
    assert queue(db, event="notify.email_failed") == []
    notify_send.flush_email(db, t0 + timedelta(minutes=120))
    assert {r.status for r in queue(db, channel="email")} == {"failed"}
    [notice] = queue(db, event="notify.email_failed")   # one per cycle, not one per user
    assert (notice.channel, notice.target) == ("telegram", "-1")
    # only what failed and how, never the server's reply
    assert json.loads(notice.payload) | {"at": ""} == {"reason": "smtp_send_failed", "detail": "SMTPAuthenticationError", "at": ""}


def test_deleted_user_rows_fail_without_sending(db, mails):
    add(db, row("settings.changed", channel="email", target="999", fields=["x"]))
    notify_send.flush_email(db, utcnow())
    assert mails == [] and queue(db)[0].status == "failed"


def test_failure_notices_do_not_bounce_between_channels(db, monkeypatch, mails):
    """A failed notice about the other channel never produces a new notice."""
    admin = make_user(db, "admin")
    admin.notify_all = True
    set_telegram(db)
    db.add(notify_rules.NotifyRule(group_id=None, event="notify.email_failed", telegram=True))
    db.commit()
    monkeypatch.setattr(notify_send.mailer, "send", lambda *a, **k: (_ for _ in ()).throw(MailError("down")))
    monkeypatch.setattr(notify_send, "telegram_send",
                        lambda *a: (_ for _ in ()).throw(notify_send.TelegramError("down")))
    add(db, row("notify.telegram_failed", channel="email", target=str(admin.id), count=1),
        row("notify.email_failed", target="-1", count=1))
    t0 = utcnow()
    for i in range(5):
        now = t0 + timedelta(minutes=60 * i)
        notify_send.flush_email(db, now)
        notify_send.flush_telegram(db, now)
    assert {r.status for r in queue(db)} == {"failed"} and len(queue(db)) == 2


def test_priority_rows_sent_without_waiting(db, sent_tg, mails):
    set_telegram(db)
    u = make_user(db, "anna", admin=False)
    t0 = utcnow()
    notify_send.flush_telegram(db, t0)
    notify_send.flush_email(db, t0)   # both cycles just ran
    add(db, row("security.bad_request", "1.5.5.1"),
        row("settings.changed", priority=True, fields=["urgent"]),
        row("settings.changed", channel="email", target=str(u.id), fields=["normal"]),
        row("settings.changed", channel="email", target=str(u.id), priority=True, fields=["p1"]),
        row("settings.changed", channel="email", target=str(u.id), priority=True, fields=["p2"]))
    now = t0 + timedelta(seconds=5)
    notify_send.flush_telegram(db, now)
    notify_send.flush_email(db, now)
    assert len(sent_tg) == 1 and "urgent" in sent_tg[0][1] and "1.5.5.1" not in sent_tg[0][1]
    assert len(mails) == 2 and {("p1" in m[2], "p2" in m[2]) for m in mails} == {(True, False), (False, True)}
    assert sorted(r.status for r in queue(db)) == ["pending", "pending", "sent", "sent", "sent"]


def test_run_once_uses_its_own_session(db, sent_tg, mails):
    set_telegram(db)
    u = make_user(db, "anna", admin=False)
    add(db, row("security.bad_request", "1.5.5.1"),
        row("settings.changed", channel="email", target=str(u.id), fields=["x"]))
    notify_send.run_once(utcnow())
    assert len(sent_tg) == 1 and len(mails) == 1 and {r.status for r in queue(db)} == {"sent"}


# ---------------------------------------------------------------- cleanup and wake-up

def test_old_rows_pruned_after_14_days(db):
    from app import main
    old = utcnow() - timedelta(days=15)
    recent = utcnow() - timedelta(days=13)
    a, b, c, d, e = add(db, row("settings.changed", created=old), row("settings.changed", created=old),
                        row("settings.changed", created=old), row("settings.changed", created=recent),
                        row("settings.changed", created=recent))
    a.status, b.status, d.status = "sent", "failed", "sent"
    db.commit()
    ids = {d.id, e.id}
    main._prune_once()
    assert {r.id for r in queue(db)} == ids   # old pending rows go too: they could never be sent


def test_httpcore_child_loggers_hide_the_token(caplog):
    caplog.set_level(logging.DEBUG)
    for name in ("httpx", "httpcore.http11", "httpcore.connection"):
        logging.getLogger(name).debug("request url=%s", f"https://api.telegram.org/bot{TOKEN}/sendMessage")
    assert caplog.text.count("bot<hidden>/sendMessage") == 3 and TOKEN not in caplog.text


def test_notify_loop_survives_a_failing_round(monkeypatch, caplog):
    rounds = []

    def flaky(now):
        rounds.append(now)
        if len(rounds) == 1:
            raise RuntimeError("database unavailable")
    monkeypatch.setattr(notify_send, "run_once", flaky)
    monkeypatch.setattr(notify_send, "TICK", 0.01)

    async def scenario():
        task = asyncio.create_task(REAL_NOTIFY_LOOP())
        task.add_done_callback(notify_send.log_if_crashed)
        for _ in range(200):
            if len(rounds) >= 2:
                break
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    asyncio.run(scenario())
    assert len(rounds) >= 2
    assert "notification round failed" in caplog.text and "database unavailable" in caplog.text
    assert "background task" not in caplog.text   # cancelled, not crashed
    assert notify_send._loop is None


def test_crashed_background_task_is_logged(caplog):
    async def boom():
        raise RuntimeError("kaboom")

    async def scenario():
        task = asyncio.create_task(boom(), name="notifications")
        task.add_done_callback(notify_send.log_if_crashed)
        await asyncio.gather(task, return_exceptions=True)
        await asyncio.sleep(0)
    asyncio.run(scenario())
    assert "background task notifications stopped" in caplog.text and "kaboom" in caplog.text


def test_wake_is_safe_without_a_loop_and_from_threads():
    notify_send.wake()   # nothing listening: no error

    async def scenario():
        notify_send._attach()
        await asyncio.to_thread(notify_send.wake)   # from a worker thread, like a sync endpoint
        await asyncio.wait_for(notify_send._event.wait(), 1)
    asyncio.run(scenario())
    notify_send.wake()   # the loop is closed now: still no error
    notify_send._detach()


def test_emit_wakes_the_sender_and_ignores_its_errors(db, monkeypatch):
    calls = []
    monkeypatch.setattr(notify_send, "wake", lambda: calls.append(1))
    events.emit("settings.changed", db, fields=[])
    assert calls == [1]
    monkeypatch.setattr(notify_send, "wake", lambda: 1 / 0)
    events.emit("settings.changed", db, fields=[])   # no exception



def test_no_email_rows_while_outgoing_email_is_not_set_up(db):
    admin = make_user(db, "admin")
    admin.notify_all = True
    db.commit()
    events.emit("settings.changed", db, fields=["site_name"])
    db.commit()
    assert queue(db, channel="email") == []   # could never be sent: an unauthenticated burst can't pile them up
    config.apply_overrides(MAIL)
    events.emit("settings.changed", db, fields=["site_name"])
    db.commit()
    assert [r.target for r in queue(db, channel="email")] == [str(admin.id)]


def test_a_round_takes_a_bounded_number_of_rows_oldest_first(db, sent_tg, monkeypatch):
    set_telegram(db)
    monkeypatch.setattr(notify_send, "ROUND_MAX", 3)
    add(db, *[row("settings.changed", fields=[f"f{i}"]) for i in range(5)])
    t0 = utcnow()
    notify_send.flush_telegram(db, t0)
    assert [r.status for r in queue(db)] == ["sent"] * 3 + ["pending"] * 2
    notify_send.flush_telegram(db, t0 + timedelta(seconds=60))
    assert {r.status for r in queue(db)} == {"sent"}


def _mail_error(cause):
    def send(to, subject, body, lang="en"):
        calls.append(to)
        try:
            raise cause
        except Exception as exc:
            raise MailError(f"sending failed: {exc.__class__.__name__}") from exc
    calls = []
    return send, calls


def test_dead_mail_server_stops_the_email_round(db, mails, monkeypatch):
    users = [make_user(db, f"u{i}", totp=False) for i in range(3)]
    add(db, *[row("settings.changed", channel="email", target=str(u.id), fields=["x"]) for u in users])
    send, calls = _mail_error(ConnectionRefusedError(111, "Connection refused"))
    monkeypatch.setattr(notify_send.mailer, "send", send)
    notify_send.flush_email(db, utcnow())
    assert len(calls) == 1   # the others don't wait for the same timeout
    assert {(r.status, r.attempts) for r in queue(db, channel="email")} == {("pending", 1)}


def test_a_refused_recipient_does_not_stop_the_email_round(db, mails, monkeypatch):
    import smtplib
    users = [make_user(db, f"u{i}", totp=False) for i in range(3)]
    add(db, *[row("settings.changed", channel="email", target=str(u.id), fields=["x"]) for u in users])
    send, calls = _mail_error(smtplib.SMTPRecipientsRefused({"x@example.com": (550, b"no")}))
    monkeypatch.setattr(notify_send.mailer, "send", send)
    notify_send.flush_email(db, utcnow())
    assert len(calls) == 3
