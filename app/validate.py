"""Shared rules for every value that reaches the server: forms, query strings, path ids and client JSON.

The checkers return the clean value, or None when the value isn't acceptable; the route decides what to
answer. Python's own helpers are too lenient for this: str.isdigit() accepts "²" (which int() then refuses),
int() accepts "١٢" (Arabic-Indic digits), " 5" and "1_000", and a regex "$" also matches before a final
newline. Everything here sticks to ASCII digits and full matches.

For FastAPI parameters there are ready-made types: Line[n] and Block[n] (form text), Search (a query
string), Id (a path id). A bad value stops the request before the route runs, and main.py answers it with
a 400 page (see error_text)."""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Annotated, Iterable

from fastapi import Form, Query
from pydantic import AfterValidator, BeforeValidator

from .i18n import N_, Text, UserError

ASCII_DIGITS = frozenset("0123456789")
ID_MAX_LEN = 9                 # ids: fewer than 10 digits, always within SQLite's 64-bit integers
INT_MAX_LEN = 10               # plain_int: at most 10 digits
NETWORK_MAX = 64
SEARCH_MAX = 100

_RUSTDESK_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PEER_ADDRESS = re.compile(r"[A-Za-z0-9._:@\[\]-]{1,128}")   # an address book contact: ID, IP, host, [IPv6]:port
_TELEGRAM_CHAT = re.compile(r"-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{2,63}")
_VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")
_BUILD = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\+[0-9]{3}")
_COLOR = re.compile(r"#[0-9a-fA-F]{6}")
_EMAIL = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# messages of the 400 page (main.py) and of the routes that check by hand
BAD_TEXT = N_("A field contains characters that aren't allowed.")
BAD_ID = N_("The page address isn't valid: check the link.")
BAD_DATA = N_("Some of the data sent isn't valid. Go back, check the form and try again.")
TOO_LONG = N_("A field is too long: it takes at most {n} characters.")
MISSING = N_("A required field is empty.")


class Invalid(UserError):
    """A value a route refuses: main.py answers with a 400 page carrying the message (a str or a Text)."""

    def __init__(self, msg: str | Text = BAD_DATA, **kw):
        if isinstance(msg, Text):
            super().__init__(msg.msg, **msg.kw)
        else:
            super().__init__(msg, **kw)


# ---------------------------------------------------------------- checkers

def digits(text) -> bool:
    """A non-empty string of ASCII digits only."""
    return isinstance(text, str) and bool(text) and all(c in ASCII_DIGITS for c in text)


def plain_int(text, lo: int, hi: int) -> int | None:
    """A whole number written with ASCII digits only (no sign, spaces or "_"), at most 10 of them, lo..hi."""
    if not digits(text) or len(text) > INT_MAX_LEN:
        return None
    value = int(text)
    return value if lo <= value <= hi else None


def plain_id(text) -> int | None:
    """A database id: ASCII digits only, fewer than 10 of them."""
    return int(text) if digits(text) and len(text) <= ID_MAX_LEN else None


def ids(values: Iterable) -> set[int] | None:
    """Every value a plain id: the set of them, else None (an empty list gives an empty set)."""
    out = set()
    for v in values:
        n = plain_id(v)
        if n is None:
            return None
        out.add(n)
    return out


def one_of(text, allowed: Iterable[str]) -> str | None:
    """The value when it is exactly one of the allowed ones."""
    return text if isinstance(text, str) and text in set(allowed) else None


def _bad_char(c: str) -> bool:
    # control characters (C0, DEL, C1) and the Unicode line and paragraph separators
    return unicodedata.category(c) in ("Cc", "Zl", "Zp")


def has_control(text: str, multiline: bool = False) -> bool:
    keep = "\n\t" if multiline else ""
    return any(_bad_char(c) and c not in keep for c in text)


def line(text, max_len: int) -> str | None:
    """One line of text, surrounding spaces removed: at most max_len characters, no control characters."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    return text if len(text) <= max_len and not has_control(text) else None


def block(text, max_len: int) -> str | None:
    """Text on several lines (a browser's \\r\\n becomes \\n), surrounding spaces removed: at most max_len
    characters, no control characters except new lines and tabs."""
    if not isinstance(text, str):
        return None
    text = text.replace("\r\n", "\n").strip()
    return text if len(text) <= max_len and not has_control(text, multiline=True) else None


def clean_line(value, max_len: int) -> str:
    """For data from RustDesk clients, which is stored rather than refused: the text with control characters
    taken out, cut to max_len."""
    text = "" if value is None else str(value)
    return "".join(c for c in text if not _bad_char(c))[:max_len]


def clean_block(value, max_len: int) -> str:
    """Like clean_line, keeping new lines and tabs."""
    text = ("" if value is None else str(value)).replace("\r\n", "\n")
    return "".join(c for c in text if not _bad_char(c) or c in "\n\t")[:max_len]


def email(text) -> str | None:
    """An email address, trimmed and lower-cased; None if it isn't one."""
    if not isinstance(text, str):
        return None
    text = text.strip().lower()
    return text if len(text) <= 254 and _EMAIL.fullmatch(text) else None


def rustdesk_id(text, address: bool = False) -> str | None:
    """A RustDesk ID (letters, digits, "-" and "_", up to 64). address=True also takes what an address book
    contact can be: an IP address, a host name or [IPv6]:port, up to 128 characters."""
    if not isinstance(text, str):
        return None
    return text if (_PEER_ADDRESS if address else _RUSTDESK_ID).fullmatch(text) else None


def ip_or_network(text) -> Network | None:
    """An IP address or a network, normalized (host bits cleared, IPv4-mapped IPv6 as IPv4), or None."""
    text = (text or "").strip() if isinstance(text, str) or text is None else ""
    if not text or len(text) > NETWORK_MAX or any(ord(c) < 33 or ord(c) > 126 for c in text):
        return None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    return net


def telegram_chat(text) -> str | None:
    """A Telegram chat: a number (negative for groups and channels) or @name. "" (no chat) is accepted.
    Surrounding spaces are removed, but a control character anywhere (a new line too) refuses it."""
    if not isinstance(text, str) or has_control(text):
        return None
    text = text.strip()
    return text if not text or _TELEGRAM_CHAT.fullmatch(text) else None


def version(text, build: bool = False) -> str | None:
    """A version like 1.5.5 (ASCII digits, at most 5 per part); build=True wants a build too: 1.5.5+001."""
    if not isinstance(text, str):
        return None
    return text if (_BUILD if build else _VERSION).fullmatch(text) else None


def color(text) -> str | None:
    """A color from a color picker: #rrggbb, or "" for the default."""
    if not isinstance(text, str):
        return None
    return text if not text or _COLOR.fullmatch(text) else None


def port_or_blank(value) -> str:
    """For forms: a stored port shown only when it is a plain 1-65535 number (clients may store anything)."""
    text = "" if value is None else str(value)
    return text if plain_int(text, 1, 65535) is not None else ""


def local_path(url, fallback: str = "/admin/") -> str:
    """A path on this site to go back to: no scheme, no //host, no backslashes or control characters."""
    if (not isinstance(url, str) or not url.startswith("/") or url.startswith("//") or "\\" in url
            or has_control(url) or len(url) > 500):
        return fallback
    return url


# ---------------------------------------------------------------- FastAPI parameter types

def _line_ok(v: str) -> str:
    if has_control(v):
        raise ValueError(BAD_TEXT)
    return v


class _TooLong(ValueError):
    def __init__(self, n: int):
        super().__init__(TOO_LONG)
        self.n = n


def _block_ok(max_len: int):
    def check(v: str) -> str:
        text = v.replace("\r\n", "\n")   # browsers send \r\n but count one character per line break
        if has_control(text, multiline=True):
            raise ValueError(BAD_TEXT)
        if len(text) > max_len:
            raise _TooLong(max_len)
        return v
    return check


def _id_ok(v):
    if isinstance(v, str) and plain_id(v) is None:
        raise ValueError(BAD_ID)
    return v


class _Line:
    def __getitem__(self, max_len: int):
        return Annotated[str, Form(max_length=max_len), AfterValidator(_line_ok)]


class _Block:
    def __getitem__(self, max_len: int):
        # no Form(max_length): it would count \r\n as two characters and refuse what the browser allowed
        return Annotated[str, Form(), AfterValidator(_block_ok(max_len))]


Line = _Line()      # form text on one line:  name: Line[64] = ""
Block = _Block()    # form text on several lines
Search = Annotated[str, Query(max_length=SEARCH_MAX), AfterValidator(_line_ok)]
Id = Annotated[int, BeforeValidator(_id_ok)]   # a path id: /admin/devices/{dev_id}


def error_text(errors: list[dict]) -> Text:
    """What the 400 page says about FastAPI's validation errors: the first one, in words."""
    for e in errors:
        kind, ctx = e.get("type", ""), e.get("ctx") or {}
        if kind == "string_too_long":
            return Text(TOO_LONG, n=ctx.get("max_length", 0))
        if kind == "missing":
            return Text(MISSING)
        if kind == "value_error" and isinstance(ctx.get("error"), _TooLong):
            return Text(TOO_LONG, n=ctx["error"].n)
        if kind == "value_error" and str(ctx.get("error", "")) in (BAD_TEXT, BAD_ID):
            return Text(str(ctx["error"]))
        if e.get("loc", ("",))[0] == "path":
            return Text(BAD_ID)
    return Text(BAD_DATA)
