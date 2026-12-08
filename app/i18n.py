"""Translations. The source language is English: every text in the code and templates is written in
English and looked up in app/locales/<code>.json ({"English text": "translation"}).
To add a language, copy app/locales/it.json, translate the values and add the code to LANGUAGES."""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

log = logging.getLogger(__name__)

LANGUAGES = {"en": "English", "it": "Italiano", "fr": "Français", "es": "Español"}
SOURCE = "en"
LOCALES = Path(__file__).parent / "locales"
COOKIE = "lang"


@lru_cache
def catalog(code: str) -> dict[str, str]:
    if code == SOURCE:
        return {}
    try:
        return json.loads((LOCALES / f"{code}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("Translations for %r not available: %s", code, exc)
        return {}


def N_(msg: str) -> str:
    """Marks a text for translation without translating it now (it is translated when shown)."""
    return msg


def valid(code: str | None) -> bool:
    return bool(code) and code in LANGUAGES


def gettext(code: str, msg: str, **kw) -> str:
    text = catalog(code).get(msg) or msg
    if kw:
        try:
            return text.format(**kw)
        except (KeyError, IndexError, ValueError):
            return msg.format(**kw)
    return text


def translator(code: str):
    code = code if valid(code) else SOURCE

    def _(msg: str, **kw) -> str:
        return gettext(code, msg, **kw)
    _.lang = code  # type: ignore[attr-defined]
    return _


def default_language() -> str:
    from .config import get_settings
    code = get_settings().default_language
    return code if valid(code) else SOURCE


def user_language(user) -> str:
    code = getattr(user, "language", "") if user else ""
    return code if valid(code) else default_language()


class Text:
    """A text to translate later, when the language is known (e.g. an error raised deep in the code)."""
    __slots__ = ("msg", "kw")

    def __init__(self, msg: str, **kw):
        self.msg, self.kw = msg, kw

    def __call__(self, code: str) -> str:
        return gettext(code, self.msg, **self.kw)

    def __str__(self) -> str:
        return self(SOURCE)

    def __eq__(self, other) -> bool:
        return str(self) == str(other)

    def __hash__(self) -> int:
        return hash(str(self))


class UserError(ValueError):
    """An error meant for the person using the panel; translated when shown."""

    def __init__(self, msg: str, **kw):
        self.text = Text(msg, **kw)
        super().__init__(str(self.text))


def localize(value, code: str) -> str:
    """Turns a str, Text or UserError into text in the given language."""
    if not value:
        return ""
    if isinstance(value, Text):
        return value(code)
    if hasattr(value, "text") and isinstance(value.text, Text):
        return value.text(code)
    return gettext(code, str(value))
