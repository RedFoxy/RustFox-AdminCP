"""One line per automatic ban in /data/logs/security.log, for fail2ban to read from the host."""
from __future__ import annotations

import ipaddress
import logging
import os
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

from .config import get_settings

_log = logging.getLogger("rustfox.security")
_log.propagate = False   # the file is the only destination
_state: dict = {"path": None, "handler": None, "warned": False}

_SLUG = re.compile(r"[^A-Za-z0-9_.-]")


def reset() -> None:
    """Closes the file and forgets it (the next write opens it again)."""
    h = _state["handler"]
    if h:
        _log.removeHandler(h)
        h.close()
    _state.update(path=None, handler=None)


def _handler(path: str):
    if _state["path"] != path:
        reset()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        h = RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        _log.addHandler(h)
        _log.setLevel(logging.INFO)
        _state.update(path=path, handler=h)
    return _state["handler"]


def _ip(ip: str) -> str:
    # Only a real address is written. "-" never matches fail2ban's <HOST>, so an unknown address can't be banned.
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return "-"


def _warn_once(path: str, exc: OSError) -> None:
    if not _state["warned"]:
        _state["warned"] = True
        logging.getLogger(__name__).warning("security log can't be written (%s): %s", path, exc)


def prepare() -> None:
    """Creates the log file at startup when the log is on. fail2ban refuses to start a jail whose logpath is
    missing, and that takes every other jail (sshd included) down with it, so the file must exist before the
    first ban."""
    s = get_settings()
    if s.security_log == "0":
        return
    try:
        _handler(s.security_log_file)   # RotatingFileHandler opens (and so creates) the file right away
    except OSError as exc:   # read-only disk or no permission: the panel still starts
        _warn_once(s.security_log_file, exc)


def ban(ip: str, level: str, minutes: int, reasons: list[str]) -> None:
    """One line per automatic ban, for fail2ban to ban the same address on the host. Never one per failure."""
    s = get_settings()
    if s.security_log == "0":
        return
    why = ",".join(r for r in (_SLUG.sub("_", x) for x in reasons) if r) or "-"
    line = (f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} rustfox-admincp ban "
            f"level={'long' if level == 'long' else 'short'} ip={_ip(ip)} minutes={int(minutes)} reason={why}")
    try:
        _handler(s.security_log_file)
        _log.info(line)
    except OSError as exc:   # read-only disk or no permission: never break a sign-in over a log line
        _warn_once(s.security_log_file, exc)
