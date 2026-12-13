"""Verified mirror of the official RustDesk release on GitHub.

The panel downloads rustdesk-update.json and its signature, checks the signature with RustDesk's public key,
and only then downloads the files listed there, checking size and SHA-256 of each one. Nothing is stored
unless everything matches, and nothing is published automatically."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
from pathlib import Path

import httpx
from sqlalchemy import select

from . import client_store as cs, events, update_signing, validate
from .config import get_settings
from .models import ClientRelease
from .settings_store import get_value, put_value

log = logging.getLogger("rustfox.official")

RELEASES_API = "https://api.github.com/repos/rustdesk/rustdesk/releases/latest"
DOWNLOAD_BASE = "https://github.com/rustdesk/rustdesk/releases/download/"
SEEN_KEY = "clients.official_latest_seen"
NOTIFIED_KEY = "clients.official_latest_notified"
MAX_METADATA = 1024 * 1024
# what the panel can host (same sets as the manual upload form)
PLATFORMS = ("windows", "macos", "linux", "android")
ARCHS = ("x86_64", "aarch64", "x86", "armv7", "universal")
FORMATS = ("exe", "msi", "dmg", "deb", "rpm", "appimage", "apk", "flatpak")


_FETCH_LOCK = threading.Lock()


class _Mismatch(Exception):
    """A downloaded file isn't what the signed metadata says."""


def _client() -> httpx.Client:
    return httpx.Client(timeout=httpx.Timeout(30.0, read=60.0), follow_redirects=True,
                        headers={"User-Agent": "RustFox-AdminCP", "Accept": "application/vnd.github+json"})


# GitHub failing since the last request that worked, per hop: notified once per streak. The API (release
# list) and the downloads (metadata, files) are separate hosts, so a working API must not re-arm the notice
# for downloads that keep failing.
_net_state = {"api": False, "download": False}


def reset_net_state() -> None:
    """Forgets the failing streaks (tests)."""
    for hop in _net_state:
        _net_state[hop] = False


def _net_ok(hop: str = "api") -> None:
    _net_state[hop] = False


class _BadData(Exception):
    """GitHub answered, but not with the data the panel expects."""


def _notice_failure(exc: Exception, hop: str) -> None:
    """Sends clients.official_failed once per failing streak of that hop."""
    if not _net_state[hop]:
        # one notice per failing streak: a later check must not repeat it until GitHub answers again
        _net_state[hop] = True
        # stable codes: the notification text is translated when it is written (notify_format.REASON_LABELS)
        extra = {"detail": exc.__class__.__name__}
        reason = "github_unreachable"
        if isinstance(exc, httpx.HTTPStatusError):
            reason, extra = "github_http", {"detail": str(exc.response.status_code)}
        elif isinstance(exc, _BadData):
            reason, extra = "github_invalid_data", {}
        events.emit("clients.official_failed", reason=reason, **extra)


def _net_error(exc: Exception, hop: str = "api") -> cs.StoreError:
    log.warning("GitHub request failed: %s", exc)
    _notice_failure(exc, hop)
    return cs.StoreError("GitHub can't be reached right now. Check the server's internet access and try again.")


def _latest_tag(http: httpx.Client) -> str:
    try:
        r = http.get(RELEASES_API)
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise _net_error(e)
    try:
        body = r.json()
        if not isinstance(body, dict):
            raise _BadData("not a JSON object")
    except ValueError as e:   # a 200 answer that isn't JSON
        raise _net_error(_BadData(str(e)))
    except _BadData as e:
        raise _net_error(e)
    tag = body.get("tag_name")
    if not isinstance(tag, str) or not validate.version(tag):
        log.warning("GitHub returned a tag the panel doesn't recognise: %r", str(tag)[:64])
        _notice_failure(_BadData("tag_name"), "api")
        raise cs.StoreError("GitHub returned a version number the panel doesn't recognise.")
    _net_ok()   # GitHub answered with usable data
    return tag


def _get_small(http: httpx.Client, url: str) -> bytes:
    """Downloads a small file (the metadata), refusing anything unreasonably big."""
    try:
        with http.stream("GET", url) as r:
            r.raise_for_status()
            data = b""
            for chunk in r.iter_bytes():
                data += chunk
                if len(data) > MAX_METADATA:
                    raise cs.StoreError("The release information from GitHub is too big to be right.")
    except httpx.HTTPError as e:
        raise _net_error(e, "download")
    _net_ok("download")
    return data


def _download(http: httpx.Client, url: str, tmp: Path, size: int, sha256: str) -> None:
    """Streams a file to tmp, aborting as soon as it is bigger than declared, then checks size and hash."""
    digest, got = hashlib.sha256(), 0
    try:
        with http.stream("GET", url) as r, open(tmp, "wb") as out:
            r.raise_for_status()
            for chunk in r.iter_bytes(1024 * 256):
                got += len(chunk)
                if got > size:
                    raise _Mismatch("bigger than declared")
                digest.update(chunk)
                out.write(chunk)
    except httpx.HTTPError as e:
        raise _net_error(e, "download")
    if got != size or digest.hexdigest() != sha256:
        raise _Mismatch("size or hash differs")


def _fail_verify(reason: str, tag: str, **extra) -> cs.StoreError:
    events.emit("clients.official_failed", tag=tag, reason=reason, **extra)
    log.warning("official release %s rejected: %s %s", tag, reason, extra)
    return cs.StoreError("The release from GitHub didn't pass verification (signature, size or checksum), so nothing was saved.")


def fetch_latest(db, user: str, http: httpx.Client | None = None) -> ClientRelease:
    """Mirrors the latest official release (unpublished). Raises StoreError and leaves nothing behind on failure."""
    if not _FETCH_LOCK.acquire(blocking=False):
        raise cs.StoreError("A download from GitHub is already running.")
    own = http is None
    http = http or _client()
    incoming = Path(get_settings().clients_dir) / ".incoming"
    temps: list[Path] = []
    tag, created, created_id = None, None, None
    try:
        tag = _latest_tag(http)
        if db.scalars(select(ClientRelease).where(ClientRelease.kind == "official",
                                                  ClientRelease.version == tag)).first():
            raise cs.StoreError("Version {version} is already on this panel. Delete it first if you want to "
                                "download it again.", version=tag)
        base = DOWNLOAD_BASE + tag + "/"
        metadata = _get_small(http, base + cs.METADATA_NAME)
        sig = _get_small(http, base + cs.SIG_NAME)
        # read the module attributes at call time (tests replace the key)
        if not update_signing.verify_metadata(metadata, sig, update_signing.OFFICIAL_KEY_ID,
                                              update_signing.OFFICIAL_PUBLIC_KEY):
            raise _fail_verify("bad_signature", tag)
        try:
            meta = json.loads(metadata)
            ok = (isinstance(meta, dict) and meta.get("version") == tag and meta.get("release_id") == tag
                  and isinstance(meta.get("artifacts"), list))
        except ValueError:
            ok = False
        if not ok:
            raise _fail_verify("version_mismatch", tag)

        wanted = []
        for a in meta["artifacts"]:
            try:
                url, name = a["url"], a["file_name"]
                size, sha, plat, arch, fmt = a["size"], str(a["sha256"]).lower(), a["platform"], a["arch"], a["format"]
                good = (isinstance(url, str) and url.startswith(base) and "/" not in url[len(base):]
                        and isinstance(name, str) and url[len(base):] == name
                        and isinstance(size, int) and not isinstance(size, bool) and size > 0
                        and re.fullmatch(r"[0-9a-f]{64}", sha) is not None)
            except (KeyError, TypeError):
                good = False
            if not good:
                log.warning("official release %s: artifact skipped (not under the official URL or malformed): %r", tag, a)
                continue
            if plat not in PLATFORMS or arch not in ARCHS or fmt not in FORMATS:
                log.info("official release %s: %s skipped (%s/%s/%s isn't hosted by the panel)", tag, name, plat, arch, fmt)
                continue
            wanted.append((name, url, size, sha, plat, arch, fmt))
        if not wanted:
            raise cs.StoreError("The release from GitHub has no files this panel can host.")

        incoming.mkdir(parents=True, exist_ok=True, mode=0o755)
        for name, url, size, sha, *_rest in wanted:
            tmp = incoming / secrets.token_hex(16)
            temps.append(tmp)
            try:
                _download(http, url, tmp, size, sha)
            except _Mismatch:
                raise _fail_verify("file_mismatch", tag, file=name)
        for (name, _url, size, sha, plat, arch, fmt), tmp in zip(wanted, temps):
            f = cs.add_file(db, "official", tag, plat, arch, fmt, name, tmp, size, sha, user)
            created = f.release
            created_id = created.id   # this run made the release (it didn't exist when we started)
        _net_ok()
        events.emit("clients.official_fetched", version=tag, files=len(wanted))
        return created
    except Exception:
        db.rollback()
        if created_id is not None:   # only a release this run created is dropped
            rel = db.get(ClientRelease, created_id)
            if rel is not None and not rel.published:
                try:
                    cs.delete_release(db, rel.id, notify=False)
                except Exception:  # pragma: no cover
                    log.exception("could not remove the partial release")
                    db.rollback()
        raise
    finally:
        for t in temps:
            t.unlink(missing_ok=True)
        if own:
            http.close()
        _FETCH_LOCK.release()


def _xyz(v: str) -> tuple:
    return tuple(int(n) for n in v.split("."))


def newer_than_published(db, tag: str) -> bool:
    cur = cs.published(db, "official")
    return bool(validate.version(tag)) and (cur is None or not validate.version(cur.version) or _xyz(tag) > _xyz(cur.version))


def check_latest(db, http: httpx.Client | None = None) -> str | None:
    """Remembers the newest official tag (settings) and announces it once. Raises StoreError if GitHub is unreachable."""
    own = http is None
    http = http or _client()
    try:
        tag = _latest_tag(http)
    finally:
        if own:
            http.close()
    _net_ok()
    put_value(db, SEEN_KEY, tag)
    if newer_than_published(db, tag) and get_value(db, NOTIFIED_KEY) != tag:
        put_value(db, NOTIFIED_KEY, tag)
        events.emit("clients.official_available", db, version=tag)
    db.flush()
    return tag
