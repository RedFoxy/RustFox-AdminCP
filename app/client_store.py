"""Storage and rules for the client installers the panel distributes.

Files live under CLIENTS_DIR/<kind>/<release_id>/<file_name>. Every path is derived from database
rows (never from request data), and file names are cleaned before they are used."""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import zipfile
from datetime import timezone
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import select

from . import events, update_signing
from .config import get_settings
from .db import utcnow
from .i18n import UserError
from .models import ClientFile, ClientRelease
from .settings_store import get_value, put_value

TOKEN_KEY = "clients.update_token"
METADATA_NAME = "rustdesk-update.json"
SIG_NAME = METADATA_NAME + ".sig"
KINDS = ("official", "custom")
VERSION_RE = {"custom": re.compile(r"^\d+\.\d+\.\d+\+\d{3}$"), "official": re.compile(r"^\d+\.\d+\.\d+$")}
FOUND_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+(?:\+\d{3})?)")
NAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._+-]")
MODE_KEY = "clients.mode"
MODES = ("official", "hosted", "custom")
# Names the panel writes itself next to the installers; an upload must never replace them.
RESERVED_NAMES = {n.lower() for n in (METADATA_NAME, SIG_NAME, METADATA_NAME + ".tmp", SIG_NAME + ".tmp")}


class StoreError(UserError):
    pass


# ---- names -----------------------------------------------------------------------------------

# extension -> (platform, format); checked in order, so ".apk" can't be confused with others
_EXTENSIONS = {
    ".exe": ("windows", "exe"), ".msi": ("windows", "msi"),
    ".dmg": ("macos", "dmg"),
    ".deb": ("linux", "deb"), ".rpm": ("linux", "rpm"), ".appimage": ("linux", "appimage"),
    ".flatpak": ("linux", "flatpak"),
    ".apk": ("android", "apk"),
}
# (substring of the lower-case name, arch): the first match wins, so "x86_64" goes before "x86"
_ARCHS = (("x86_64", "x86_64"), ("x64", "x86_64"), ("amd64", "x86_64"), ("aarch64", "aarch64"),
          ("arm64", "aarch64"), ("armv7", "armv7"), ("universal", "universal"),
          ("x86", "x86"), ("i386", "x86"))


def parse_name(file_name: str) -> dict:
    """Best-effort guess of version, platform, architecture and format from an installer's name."""
    low = file_name.lower()
    info = {"version": None, "platform": None, "arch": None, "format": None}
    for ext, (platform, fmt) in _EXTENSIONS.items():
        if low.endswith(ext):
            info["platform"], info["format"] = platform, fmt
            break
    m = FOUND_VERSION_RE.search(file_name)
    if m:
        info["version"] = m.group(1)
    for needle, arch in _ARCHS:
        if needle in low:
            info["arch"] = arch
            break
    return info


def clean_name(file_name: str) -> str:
    """Drops any path and every character outside [A-Za-z0-9._+-]."""
    base = re.split(r"[\\/]", file_name or "")[-1]
    name = NAME_CHARS_RE.sub("", base)
    if not name or name.startswith("."):
        raise StoreError("This file name isn't valid.")
    name = name[:200]
    if name.lower() in RESERVED_NAMES:
        raise StoreError("This file name is reserved for the update metadata. Rename the file and try again.")
    return name


_SIGNATURES = {
    "exe": b"MZ", "msi": bytes.fromhex("D0CF11E0A1B11AE1"), "apk": b"PK\x03\x04", "zip": b"PK\x03\x04",
    "deb": b"!<arch>\n", "rpm": b"\xed\xab\xee\xdb", "appimage": b"\x7fELF",
}


def sniff_ok(fmt: str, head: bytes) -> bool:
    """Checks the first bytes of an upload against the format. dmg is checked later with dmg_ok."""
    if fmt == "dmg":
        return True
    sig = _SIGNATURES.get(fmt)
    return sig is None or head.startswith(sig)


def dmg_ok(path: Path) -> bool:
    """A dmg carries the 'koly' marker in its last 512 bytes."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - 512))
        return b"koly" in f.read()


def validate_version(kind: str, version: str) -> str:
    version = (version or "").strip()
    if kind not in VERSION_RE:
        raise StoreError("Unknown kind of release.")
    if not VERSION_RE[kind].match(version):
        if kind == "custom":
            raise StoreError("The version of a custom client needs a build number, like 1.5.5+001.")
        raise StoreError("The version must look like 1.5.5.")
    return version


def _release_id(kind: str, version: str) -> str:
    return version if kind == "official" else "v" + version


# ---- paths -----------------------------------------------------------------------------------

def release_dir(kind: str, release_id: str) -> Path:
    return Path(get_settings().clients_dir) / kind / release_id


def file_path(rel: ClientRelease, f: ClientFile) -> Path:
    return release_dir(rel.kind, rel.release_id) / f.file_name


ZIP_DIR = ".zip"


def zip_path(rel: ClientRelease, f: ClientFile) -> Path:
    """Where the zipped copy of a Windows file is cached (derived from database rows only)."""
    return release_dir(rel.kind, rel.release_id) / ZIP_DIR / (f.file_name + ".zip")


def cached_zip(rel: ClientRelease, f: ClientFile) -> Path:
    """The zip holding one file under its own name, created on first use."""
    target = zip_path(rel, f)
    if target.is_file():
        return target
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = target.with_name(f"{target.name}.{secrets.token_hex(4)}.tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(file_path(rel, f), f.file_name)
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return target


def _remove_cached_zip(target: Path) -> None:
    target.unlink(missing_ok=True)
    try:
        target.parent.rmdir()
    except OSError:
        pass


def _remove_empty_dirs(path: Path) -> None:
    root = Path(get_settings().clients_dir)
    for d in (path, path.parent):
        if d != root and root in d.parents:
            try:
                d.rmdir()
            except OSError:
                break


# ---- queries ---------------------------------------------------------------------------------

def published(db, kind: str) -> ClientRelease | None:
    return db.scalars(select(ClientRelease).where(
        ClientRelease.kind == kind, ClientRelease.published.is_(True))).first()


def next_custom_version(db, base: str) -> str:
    """The next free build number for a base version, e.g. 1.5.5+003."""
    versions = db.scalars(select(ClientRelease.version).where(
        ClientRelease.kind == "custom", ClientRelease.version.like(base + "+%")))
    nums = [int(v.rsplit("+", 1)[1]) for v in versions if v.rsplit("+", 1)[1].isdigit()]
    return f"{base}+{max(nums, default=0) + 1:03d}"


# ---- distribution mode -----------------------------------------------------------------------

def get_mode(db) -> str:
    mode = get_value(db, MODE_KEY)
    return mode if mode in MODES else "official"


def set_mode(db, mode: str) -> None:
    if mode not in MODES:
        raise StoreError("Unknown distribution mode.")
    if mode == "hosted":
        rel = published(db, "official")
        if rel is None:
            raise StoreError("Upload and publish an official client first, then switch to this mode.")
        if not any((f.platform, f.arch, f.format) == ("windows", "x86_64", "exe") for f in rel.files):
            raise StoreError("The published official release needs a Windows x86_64 exe file for this mode.")
    if mode == "custom" and published(db, "custom") is None:
        raise StoreError("Upload and publish a custom client first, then switch to this mode.")
    put_value(db, MODE_KEY, mode)
    db.commit()


# ---- update token ----------------------------------------------------------------------------

def update_token(db) -> str:
    token = get_value(db, TOKEN_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        put_value(db, TOKEN_KEY, token)
        db.commit()
    return token


def update_url_problem() -> str:
    """'' when PUBLIC_URL can serve the update server; otherwise why it can't ('port' or 'https').
    The RustDesk client rejects update URLs with a port, and the update link needs HTTPS."""
    u = urlparse(get_settings().public_url)
    try:
        port = u.port
    except ValueError:
        port = -1
    if port is not None:
        return "port"
    return "" if u.scheme == "https" else "https"


def update_base_url(db) -> str:
    return f"{get_settings().public_url.rstrip('/')}/updates/{update_token(db)}"


def rotate_update_token(db) -> None:
    """New secret in the update URLs; the published custom release gets its metadata rewritten."""
    put_value(db, TOKEN_KEY, secrets.token_urlsafe(32))
    db.commit()
    rel = published(db, "custom")
    if rel:
        write_metadata(db, rel, update_base_url(db))
    events.emit("clients.update_token_rotated")


# ---- metadata --------------------------------------------------------------------------------

def write_metadata(db, rel: ClientRelease, base_url: str) -> None:
    """Writes rustdesk-update.json and its signature next to the files of a release."""
    stamp = rel.published_at or utcnow()
    doc = {
        "schema_version": 1, "app": "rustdesk", "package_id": "rustdesk",
        "version": rel.version, "release_id": rel.release_id,
        "published_at": stamp.replace(tzinfo=timezone.utc).isoformat(timespec="seconds"),
        "signature_key_id": update_signing.CUSTOM_KEY_ID,
        "artifacts": [{
            "platform": f.platform, "arch": f.arch, "format": f.format,
            "url": f"{base_url}/rustdesk/rustdesk/releases/download/{rel.release_id}/{f.file_name}",
            "file_name": f.file_name, "size": f.size, "sha256": f.sha256,
        } for f in rel.files],
    }
    raw = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
    d = release_dir(rel.kind, rel.release_id)
    d.mkdir(parents=True, exist_ok=True, mode=0o755)
    for name, data in ((METADATA_NAME, raw), (SIG_NAME, update_signing.sign_metadata(raw))):
        tmp = d / (name + ".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, d / name)


def _refresh_metadata(db, rel: ClientRelease) -> None:
    if rel.kind == "custom" and rel.published:
        write_metadata(db, rel, update_base_url(db))


def _is_win_exe(f: ClientFile) -> bool:
    return (f.platform, f.arch, f.format) == ("windows", "x86_64", "exe")


# ---- changes ---------------------------------------------------------------------------------

def add_file(db, kind, version, platform, arch, fmt, file_name, tmp_path: Path, size: int,
             sha256: str, user: str) -> ClientFile:
    """Registers an uploaded file (already on disk at tmp_path) and moves it into its release folder."""
    version = validate_version(kind, version)
    name = clean_name(file_name)
    rel = db.scalars(select(ClientRelease).where(
        ClientRelease.kind == kind, ClientRelease.version == version)).first()
    if rel is None:
        rel = ClientRelease(kind=kind, version=version, release_id=_release_id(kind, version))
        db.add(rel)
        db.flush()
    elif any((f.platform, f.arch, f.format) == (platform, arch, fmt) for f in rel.files):
        raise StoreError("This release already has a file for that system and format. Delete it first.")
    elif any(f.file_name == name for f in rel.files):
        raise StoreError("This release already has a file with that name.")
    dest = release_dir(kind, rel.release_id) / name
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    os.replace(tmp_path, dest)
    os.chmod(dest, 0o644)
    f = ClientFile(release_id=rel.id, platform=platform, arch=arch, format=fmt, file_name=name,
                   size=size, sha256=sha256, uploaded_by=user)
    db.add(f)
    try:
        db.flush()
        db.refresh(rel)
        _refresh_metadata(db, rel)
        db.commit()
    except Exception:
        db.rollback()
        dest.unlink(missing_ok=True)
        _remove_empty_dirs(dest.parent)
        raise
    events.emit("clients.file_added", kind=kind, release_id=rel.release_id, file=name)
    return f


def delete_file(db, file_id: int) -> None:
    f = db.get(ClientFile, file_id)
    if f is None:
        raise StoreError("That file doesn't exist.")
    rel = f.release
    if rel.published and len(rel.files) <= 1:
        raise StoreError("The published release needs at least one file. Publish another release first.")
    if rel.kind == "official" and rel.published and _is_win_exe(f) and get_mode(db) == "hosted":
        raise StoreError("The hosted mode needs this Windows 64 bit exe. Switch the distribution mode first, "
                         "then delete it.")
    path, zpath, name = file_path(rel, f), zip_path(rel, f), f.file_name
    db.delete(f)
    db.flush()
    db.refresh(rel)
    _refresh_metadata(db, rel)
    db.commit()
    path.unlink(missing_ok=True)
    _remove_cached_zip(zpath)
    _remove_empty_dirs(path.parent)
    events.emit("clients.file_deleted", kind=rel.kind, release_id=rel.release_id, file=name)


def delete_release(db, release_pk: int) -> None:
    rel = db.get(ClientRelease, release_pk)
    if rel is None:
        raise StoreError("That release doesn't exist.")
    if rel.published:
        if rel.kind == "custom":
            raise StoreError("Rebuilt clients get the published version when they check for updates, "
                             "so it can't be deleted. Publish another one first.")
        if get_mode(db) == "hosted":
            raise StoreError("This version is in use: the hosted mode installs it. "
                             "Choose another mode first, or publish another version.")
    d = release_dir(rel.kind, rel.release_id)
    kind, rid = rel.kind, rel.release_id
    db.delete(rel)
    db.commit()
    shutil.rmtree(d, ignore_errors=True)
    _remove_empty_dirs(d)
    events.emit("clients.release_deleted", kind=kind, release_id=rid)


def publish(db, release_pk: int) -> None:
    """Makes a release the published one for its kind (only one per kind)."""
    rel = db.get(ClientRelease, release_pk)
    if rel is None:
        raise StoreError("That release doesn't exist.")
    if not rel.files:
        raise StoreError("Upload at least one file before publishing this release.")
    if rel.kind == "official" and get_mode(db) == "hosted" and not any(_is_win_exe(f) for f in rel.files):
        raise StoreError("This version has no Windows 64 bit exe, which the hosted mode needs. "
                         "Switch the distribution mode first, then publish it.")
    for other in db.scalars(select(ClientRelease).where(
            ClientRelease.kind == rel.kind, ClientRelease.published.is_(True))):
        other.published = False
    rel.published = True
    rel.published_at = utcnow()
    db.flush()
    _refresh_metadata(db, rel)
    db.commit()
    events.emit("clients.release_published", kind=rel.kind, release_id=rel.release_id)
