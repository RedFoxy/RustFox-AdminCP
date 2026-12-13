"""Daily check for a newer RustFox AdminCP release: the admin banner and one notification per version."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta

import httpx
from sqlalchemy.orm import Session

from . import events, settings_store
from .config import get_settings
from .db import SessionLocal, utcnow
from .version import __version__

log = logging.getLogger("rustfox.update")

TAGS_API = "https://api.github.com/repos/RedFoxy/RustFox-AdminCP/tags"
RELEASE_URL = "https://github.com/RedFoxy/RustFox-AdminCP/releases/tag/v{version}"
LAST_CHECK, LATEST, NOTIFIED = "admincp.last_check", "admincp.latest", "admincp.notified"

_lock = threading.Lock()
_latest: str | None = None   # the latest known version; None until loaded
_loaded = False


def reset_cache() -> None:
    """Forgets the cached version (tests)."""
    global _latest, _loaded
    with _lock:
        _latest, _loaded = None, False


def parse_version(tag: str) -> tuple[int, int, int] | None:
    """'v2026.12.14' -> (2026, 12, 14); any other tag -> None."""
    if not isinstance(tag, str) or not tag.startswith("v"):
        return None
    parts = tag[1:].split(".")
    if len(parts) != 3 or not all(p.isascii() and p.isdigit() for p in parts):
        return None
    return int(parts[0]), int(parts[1]), int(parts[2])


MAX_PAGES = 10   # 100 tags a page: a thousand tags is far more than this project will ever have


def latest_version(client: httpx.Client) -> str | None:
    """The highest valid tag, without the 'v'. Follows GitHub's pagination (Link: rel="next")."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": f"RustFox-AdminCP/{__version__}"}
    best: tuple[int, int, int] | None = None
    url: str | None = TAGS_API
    params: dict | None = {"per_page": 100}
    for _page in range(MAX_PAGES):
        r = client.get(url, params=params, headers=headers)
        r.raise_for_status()
        tags = r.json()
        if not isinstance(tags, list):
            raise ValueError("unexpected answer from GitHub")
        for tag in tags:
            v = parse_version(tag.get("name", "")) if isinstance(tag, dict) else None
            if v and (best is None or v > best):
                best = v
        nxt = r.links.get("next", {}).get("url")
        if not nxt or not nxt.startswith("https://api.github.com/"):
            break
        url, params = nxt, None   # the next link already carries per_page and page
    return ".".join(map(str, best)) if best else None


def _newer(version: str | None) -> bool:
    v, cur = parse_version("v" + (version or "")), parse_version("v" + __version__)
    return bool(v and cur and v > cur)


def _set_cache(version: str | None) -> None:
    global _latest, _loaded
    with _lock:
        _latest, _loaded = version, True


def check(db: Session, client: httpx.Client | None = None) -> str | None:
    """At most once a day: looks for a newer release and, once per version, emits admincp.update_available.
    Returns the newer version, or None. Network errors are only logged, and the check is tried again at the
    next pass (the day starts counting from the last check that worked)."""
    if not get_settings().update_check:
        return None
    last = settings_store.get_value(db, LAST_CHECK)
    if last:
        try:
            if utcnow() - datetime.fromisoformat(last) < timedelta(hours=24):
                return None
        except ValueError:
            pass
    own = client is None
    try:
        if own:
            client = httpx.Client(timeout=10, verify=True)
        found = latest_version(client)
    except (httpx.HTTPError, ValueError) as exc:
        # last_check stays as it was: the next hourly pass tries again
        log.warning("check for a newer RustFox AdminCP failed: %s", exc.__class__.__name__)
        return None
    finally:
        if own and client is not None:
            client.close()
    settings_store.put_value(db, LAST_CHECK, utcnow().isoformat())
    db.commit()
    if not found:
        return None
    settings_store.put_value(db, LATEST, found)
    _set_cache(found)
    if not _newer(found):
        db.commit()
        return None
    if settings_store.get_value(db, NOTIFIED) != found:
        events.emit("admincp.update_available", db, version=found, current=__version__,
                    url=RELEASE_URL.format(version=found))
        settings_store.put_value(db, NOTIFIED, found)
    db.commit()
    return found


def available() -> str | None:
    """The newer version to show in the banner, or None. Loaded once from the settings table."""
    if not get_settings().update_check:
        return None
    if not _loaded:
        db = SessionLocal()
        try:
            _set_cache(settings_store.get_value(db, LATEST) or None)
        except Exception:
            return None
        finally:
            db.close()
    return _latest if _newer(_latest) else None
