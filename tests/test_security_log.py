"""The security log read by fail2ban: one line per ban (not per failure), never forged, never with secrets."""
import configparser
import os
import re
from pathlib import Path

from app import config, ipguard, security, security_log
from conftest import DEV, USER_PW, make_user

LINE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ rustfox-admincp ban level=(short|long) ip=\S+ minutes=\d+ reason=\S+$")
DATE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
F2B = Path(__file__).parent.parent / "deploy/fail2ban"


def lines():
    p = Path(os.environ["SECURITY_LOG_FILE"])
    return p.read_text().splitlines() if p.exists() else []


def fail_n(db, ip, n=None, reason="admin"):
    for _ in range(n or config.get_settings().ip_max_fail):
        ipguard.fail(db, ip, reason)
    db.commit()


def test_ban_line_format():
    security_log.ban("1.2.3.4", "short", 60, ["admin", "client"])
    [line] = lines()
    assert LINE.match(line)
    assert line.endswith(" rustfox-admincp ban level=short ip=1.2.3.4 minutes=60 reason=admin,client")


def test_failures_below_the_limit_write_nothing(db):
    fail_n(db, "203.0.113.5", config.get_settings().ip_max_fail - 1)
    assert lines() == []


def test_one_line_per_automatic_ban_with_the_real_address(db):
    fail_n(db, "203.0.113.5")
    [line] = lines()
    assert LINE.match(line) and " level=short ip=203.0.113.5 " in line and " reason=admin" in line
    assert f" minutes={config.get_settings().ip_ban_minutes} " in line


def test_ipv6_ban_writes_the_client_address_not_the_network(db):
    fail_n(db, "2001:db8:1:2:3:4:5:6")
    [line] = lines()
    assert " ip=2001:db8:1:2:3:4:5:6 " in line and "/64" not in line


def test_a_ban_rolled_back_writes_no_line_and_is_forgotten(db):
    """The line goes out only once the ban is saved: a rolled-back ban must not reach fail2ban."""
    for _ in range(config.get_settings().ip_max_fail):
        ipguard.fail(db, "203.0.113.8", "admin")
    assert lines() == [] and ipguard.check("203.0.113.8") is not None
    db.rollback()
    assert lines() == [] and ipguard.check("203.0.113.8") is None


def test_repeated_bans_become_a_long_line(db):
    s = config.get_settings()
    for _ in range(s.ip_recidive_bans):
        ipguard._bans.clear()   # the previous ban ended
        fail_n(db, "203.0.113.6")
    got = lines()
    assert len(got) == s.ip_recidive_bans
    assert " level=short " in got[0] and " level=long " in got[-1]
    assert f" minutes={s.ip_long_ban_days * 1440} " in got[-1]


def test_manual_ban_and_blacklist_write_nothing(client, db):
    make_user(db, "admin")
    assert ipguard.ban(db, "198.51.100.0/24", 30, None) is not None
    assert ipguard.add_entry(db, "deny", "192.0.2.0/24", "", None) is None
    db.commit()
    assert lines() == []


def test_failed_login_alone_writes_nothing(db):
    security.record_attempt(db, "admin", "x", "1.2.3.4", False, "bad_credentials")
    assert lines() == []


def test_no_secrets_in_log(client, db):
    make_user(db, "mario", USER_PW, admin=False, totp=False)
    for _ in range(config.get_settings().ip_max_fail):
        client.post("/api/login", json={"username": "mario", "password": "SuperSecretAttempt456", "id": DEV["id"],
                                        "uuid": DEV["uuid"]}, headers={"X-Real-IP": "203.0.113.9"})
    text = "\n".join(lines())
    assert text and "SuperSecret" not in text and "mario" not in text


def test_hostile_values_cannot_inject():
    security_log.ban('1.2.3.4 minutes=1\nfoo', "short", 5, ["a b", "c\nd"])
    [line] = lines()
    assert LINE.match(line) and " ip=- " in line
    security_log.ban("1.2.3.4", 'short ip=6.6.6.6\n', 5, ['x"y ip=6.6.6.6\n2026'])
    for line in lines():
        assert LINE.match(line) and " ip=6.6.6.6" not in line and line.count(" ip=") == 1


def test_unknown_ip_written_as_dash():
    security_log.ban("", "short", 5, ["admin"])
    assert " ip=- " in lines()[0]


def test_disabled_writes_nothing(db):
    config.apply_overrides({"security_log": "0"})
    fail_n(db, "203.0.113.5")
    assert lines() == []


def test_write_errors_are_swallowed_and_logged_once(db, caplog):
    config.apply_overrides({"security_log_file": "/proc/nonexistent/dir/security.log"})
    for ip in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
        fail_n(db, ip)   # must not raise
    assert sum("security log" in r.getMessage() for r in caplog.records) == 1


def test_malformed_tokens_below_the_limit_write_no_line(client, db):
    for _ in range(3):   # "Bearer nonsense" is too short to be a token: malformed, counted, but no ban yet
        client.post("/api/currentUser", headers={"Authorization": "Bearer nonsense"})
    assert lines() == []


def test_log_file_created_at_startup(client):
    # fail2ban won't start a jail whose log file is missing (and takes the other jails down with it)
    p = Path(os.environ["SECURITY_LOG_FILE"])
    assert p.exists() and p.read_text() == ""


def test_log_file_not_created_when_off():
    from app import settings_store
    from app.db import SessionLocal
    config.apply_overrides({"security_log": "0"})
    security_log.prepare()
    assert not Path(os.environ["SECURITY_LOG_FILE"]).exists()
    config.apply_overrides({})
    db = SessionLocal()
    try:
        settings_store.load(db)   # switched on again (from the panel): the file appears without a restart
    finally:
        db.close()
    assert Path(os.environ["SECURITY_LOG_FILE"]).exists()


def test_startup_survives_an_unwritable_log(caplog):
    config.apply_overrides({"security_log_file": "/proc/nonexistent/dir/security.log"})
    security_log.prepare()   # must not raise
    assert sum("security log" in r.getMessage() for r in caplog.records) == 1


# ---- the example fail2ban files

def _failregex(name):
    cp = configparser.RawConfigParser(interpolation=None)
    cp.read(F2B / "filter.d" / name)
    d = cp["Definition"]
    assert "datepattern" in d and "<HOST>" in d["failregex"]
    return re.compile(d["failregex"].strip().replace("<HOST>", r"(?P<host>[0-9a-fA-F:.]+)"))


def test_filters_read_the_time_as_utc():
    # The panel writes UTC with a trailing "Z". Without %z fail2ban reads the time as local and, on a host
    # that isn't on UTC, every line falls outside findtime: nobody would ever be banned.
    security_log.ban("1.2.3.4", "short", 60, ["admin"])
    assert DATE.match(lines()[0]).group().endswith("Z")
    for name in ("rustfox-admincp.conf", "rustfox-admincp-long.conf"):
        cp = configparser.RawConfigParser(interpolation=None)
        cp.read(F2B / "filter.d" / name)
        assert cp["Definition"]["datepattern"].strip() == "^%%Y-%%m-%%dT%%H:%%M:%%S%%z", name


def test_filters_match_only_their_level():
    short, long = _failregex("rustfox-admincp.conf"), _failregex("rustfox-admincp-long.conf")
    security_log.ban("1.2.3.4", "short", 60, ["admin"])
    security_log.ban("2001:db8::7", "long", 10080, ["admin", "client"])
    s_line, l_line = (DATE.sub("", x) for x in lines())   # fail2ban removes the date before matching
    assert s_line.startswith(" ") and l_line.startswith(" ")
    assert short.match(s_line).group("host") == "1.2.3.4" and not long.match(s_line)
    assert long.match(l_line).group("host") == "2001:db8::7" and not short.match(l_line)


def test_filters_ignore_unknown_address_and_forged_lines():
    for name in ("rustfox-admincp.conf", "rustfox-admincp-long.conf"):
        rx = _failregex(name)
        lvl = "short" if name == "rustfox-admincp.conf" else "long"
        assert not rx.match(f" rustfox-admincp ban level={lvl} ip=- minutes=60 reason=admin")
        assert not rx.match(f" rustfox-admincp ban level={lvl} ip=1.1.1.1 minutes=60 reason=a ip=6.6.6.6")


def test_example_files():
    assert not (F2B / "filter.d/rustfox-admincp-recidive.conf").exists()
    jail = (F2B / "jail.d/rustfox-admincp.conf").read_text()
    assert "%(" not in jail   # interpolation is not defined in jail sections: it breaks the whole fail2ban config
    jail = re.sub(r"[ \t]+", " ", jail)   # the files align the "=" signs
    for needle in ("[rustfox-admincp]", "[rustfox-admincp-long]", "filter = rustfox-admincp-long",
                   "DOCKER-USER", "/opt/rustfox-admincp/data/logs/security.log", "maxretry = 1",
                   "findtime = 1m", "bantime = 1h", "bantime = 1w", "iptables-allports"):
        assert needle in jail, needle
    actions = re.findall(r"iptables-allports\[[^\]]*\]", jail)
    assert len(actions) == 4 and all("protocol=all" in a for a in actions)   # UDP 21116 too, not only TCP
    assert jail.count("# ignoreip = 127.0.0.1/8 ::1 ") == 2
