"""The shared input rules (app/validate.py)."""
import ipaddress

import pytest

from app import validate as v

BAD_CHARS = ["²", "١", "\n", "\x00"]


def test_plain_int():
    assert v.plain_int("60", 1, 1440) == 60
    assert v.plain_int("0", 0, 5) == 0
    assert v.plain_int("1441", 1, 1440) is None          # out of range
    assert v.plain_int("99999999999", 0, 10**12) is None  # 11 digits: too long
    for bad in BAD_CHARS + ["", "-1", " 5", "5 ", "1_0", "+5", "6\n", "1.5", None, 5]:
        assert v.plain_int(bad, 0, 10**9) is None, repr(bad)
    assert v.plain_int("١٢", 0, 100) is None and v.plain_int("²", 0, 100) is None


def test_plain_id_and_ids():
    assert v.plain_id("123456789") == 123456789
    assert v.plain_id("1234567890") is None            # 10 digits
    assert v.plain_id("99999999999999999999") is None
    for bad in BAD_CHARS + ["", "-1", "1 "]:
        assert v.plain_id(bad) is None, repr(bad)
    assert v.ids(["1", "2", "2"]) == {1, 2}
    assert v.ids([]) == set()
    assert v.ids(["1", "²"]) is None and v.ids(["1", "١"]) is None and v.ids(["1", "1\n"]) is None


def test_one_of():
    assert v.one_of("email", ("email", "telegram")) == "email"
    for bad in ["Email", "email ", "email\n", "x" * 10_000, "", "²", None]:
        assert v.one_of(bad, ("email", "telegram")) is None, repr(bad)


def test_line():
    assert v.line("  Mario Rossi ", 64) == "Mario Rossi"
    assert v.line("", 64) == ""
    assert v.line("Città ²", 64) == "Città ²"            # any printable character is fine in a text
    assert v.line("x" * 65, 64) is None                   # too long
    for bad in ["a\nb", "a\x00b", "a\rb", "a\tb", "a\x7fb", "a\x85b", "a b", None]:
        assert v.line(bad, 64) is None, repr(bad)


def test_block():
    assert v.block(" uno\r\ndue\tcon tab \n", 100) == "uno\ndue\tcon tab"
    assert v.block("x" * 101, 100) is None
    for bad in ["a\x00b", "a\rb", "a\x1bb", "a b"]:
        assert v.block(bad, 100) is None, repr(bad)


def test_clean_for_client_data():
    assert v.clean_line("pc\x00-\nuno", 255) == "pc-uno"
    assert v.clean_line(None, 5) == "" and v.clean_line(12345678, 5) == "12345"
    assert v.clean_block("a\r\nb\x00c\td", 100) == "a\nbc\td"


def test_email():
    assert v.email(" Mario@Example.COM ") == "mario@example.com"
    for bad in ["mario", "mario@example", "mario@exa\nmple.com", "ma rio@example.com", "mario@exa\x00mple.com",
                "m²@example.com", "x" * 250 + "@example.com", ""]:
        assert v.email(bad) is None, repr(bad)


def test_rustdesk_id():
    assert v.rustdesk_id("123456789") == "123456789"
    assert v.rustdesk_id("my-pc_1") == "my-pc_1"
    for bad in ["", "123 456", "123456789\n", "١٢٣", "²", "\x00", "x" * 65, "10.0.0.1", None]:
        assert v.rustdesk_id(bad) is None, repr(bad)
    assert v.rustdesk_id("10.0.0.1", address=True) == "10.0.0.1"
    assert v.rustdesk_id("[::1]:21118", address=True) == "[::1]:21118"
    assert v.rustdesk_id("host\n", address=True) is None and v.rustdesk_id("x" * 129, address=True) is None


def test_ip_or_network():
    assert v.ip_or_network(" 203.0.113.7 ") == ipaddress.ip_network("203.0.113.7/32")
    assert v.ip_or_network("192.168.1.5/16") == ipaddress.ip_network("192.168.0.0/16")
    assert v.ip_or_network("::ffff:10.0.0.1") == ipaddress.ip_network("10.0.0.1/32")
    for bad in ["", "1.2.3", "1.2.3.4/²", "١.2.3.4", "1.2.3.4\n5", "1.2.3.4/33", "x" * 65, "1.2.3.4\x00", None]:
        assert v.ip_or_network(bad) is None, repr(bad)


def test_telegram_chat():
    assert v.telegram_chat("-1001234567890") == "-1001234567890"
    assert v.telegram_chat(" @canale_1 ") == "@canale_1"
    assert v.telegram_chat("") == ""
    for bad in ["123\n", "12\n3", "-١٢٣", "²", "@ab", "@1abc", "12 34", "1" * 21, "\x00", "@" + "a" * 65]:
        assert v.telegram_chat(bad) is None, repr(bad)


def test_version_and_color():
    assert v.version("1.5.5") == "1.5.5" and v.version("1.5.5+001", build=True) == "1.5.5+001"
    for bad in ["1.5", "1.5.5+001", "١.5.5", "1.5.5\n", "123456.1.1", "1.5.²", "", None]:
        assert v.version(bad) is None, repr(bad)
    for bad in ["1.5.5", "1.5.5+01", "1.5.5+0001", "1.5.5+00١"]:
        assert v.version(bad, build=True) is None, repr(bad)
    assert v.color("#0b6bcb") == "#0b6bcb" and v.color("") == ""
    for bad in ["red", "#0b6bcb\n", "#0b6bc", "#0b6bcbb", "#٠b6bcb"]:
        assert v.color(bad) is None, repr(bad)
    assert v.port_or_blank("3389") == "3389" and v.port_or_blank("abc") == "" and v.port_or_blank("70000") == ""


def test_local_path():
    assert v.local_path("/admin/users") == "/admin/users"
    for bad in ["https://evil.example", "//evil.example", "/a\\b", "/a\nb", "admin", "/" + "a" * 600]:
        assert v.local_path(bad) == "/admin/", repr(bad)


@pytest.mark.parametrize("bad", ["²", "١", "\n", "\x00", "-1", "99999999999999999999", "x" * 10_000])
def test_every_checker_refuses_garbage_without_raising(bad):
    assert v.plain_int(bad, 0, 10**9) is None
    assert v.plain_id(bad) is None
    assert v.one_of(bad, ("a", "b")) is None
    assert v.email(bad) is None
    numeric = bad in ("-1", "99999999999999999999")
    assert v.rustdesk_id(bad) is None or numeric         # digits are a valid ID shape
    assert v.ip_or_network(bad) is None
    assert v.telegram_chat(bad) in (None, "") or numeric  # and a chat id; blank is "no chat"
    if bad in ("\n", "\x00", "x" * 10_000):
        assert v.line(bad.join("ab") if len(bad) == 1 else bad, 255) is None
