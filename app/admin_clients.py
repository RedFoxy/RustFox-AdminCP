"""Admin page for the client installers: distribution mode, uploads, versions and the update server."""
from __future__ import annotations

import hashlib
import re
import secrets
from pathlib import Path

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import ClientDisconnect

from . import client_config, client_delivery as cd, client_store as cs, events, i18n, official_mirror, update_signing
from .config import get_settings
from .db import get_db
from .i18n import Text, UserError
from .models import ClientFile, ClientRelease
from .settings_store import get_value
from .web import audit, current_user as _me, lang_of, redirect, render, require_admin

router = APIRouter(prefix="/admin/client", dependencies=[Depends(require_admin)])

PLATFORMS = ("windows", "macos", "linux", "android")
ARCHS = ("x86_64", "aarch64", "x86", "armv7", "universal")
FORMATS = ("exe", "msi", "dmg", "deb", "rpm", "appimage", "apk", "flatpak")   # AppImage is stored lower-case
PLATFORM_NAMES = {"windows": "Windows", "macos": "macOS", "linux": "Linux", "android": "Android"}
SEEN_KEY = "clients.official_latest_seen"
XYZ_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _xyz(v: str) -> tuple:
    return tuple(int(n) for n in v.split("."))


def next_versions(db) -> list[str]:
    """What to type in rdgen's app_version: the next build of the newest custom version, and of a newer official one."""
    newest = db.scalars(select(ClientRelease).where(ClientRelease.kind == "custom")
                        .order_by(ClientRelease.id.desc())).all()
    bases = []
    if newest:
        bases.append(max((r.version.split("+")[0] for r in newest), key=_xyz))
    seen = get_value(db, SEEN_KEY).strip()
    if XYZ_RE.match(seen) and (not bases or _xyz(seen) > _xyz(bases[0])):
        bases.append(seen)
    return [cs.next_custom_version(db, b) for b in bases] or ["X.Y.Z+001"]


def _matrix(db, kind: str) -> dict:
    rels = db.scalars(select(ClientRelease).where(ClientRelease.kind == kind)
                      .order_by(ClientRelease.id.desc())).all()
    cols = sorted({(f.platform, f.arch, f.format) for r in rels for f in r.files},
                  key=lambda c: (PLATFORMS.index(c[0]) if c[0] in PLATFORMS else 9, c[1], c[2]))
    rows = [{"rel": r, "cells": [next((f for f in r.files if (f.platform, f.arch, f.format) == c), None)
                                 for c in cols]} for r in rels]
    return {"cols": cols, "rows": rows}


def _official_notice(db) -> str:
    """The newer official version seen on GitHub that isn't on the panel yet ('' for none)."""
    seen = get_value(db, SEEN_KEY).strip()
    if not official_mirror.newer_than_published(db, seen):
        return ""
    stored = db.scalars(select(ClientRelease.id).where(ClientRelease.kind == "official",
                                                       ClientRelease.version == seen)).first()
    return "" if stored else seen


def _page(request: Request, db: Session, error=None, status: int = 200):
    cfg = client_config.server_config()   # reads the hbbs key file once
    nexts = next_versions(db)
    return render(request, "client.html", {
        "public_link": client_config.public_url(),
        "download_enabled": client_config.download_enabled(db),
        "otp": client_config.current_otp(db),
        "cfg": cfg, "config_string": client_config.encode(cfg), "key_ok": bool(cfg["key"]),
        "mode": cs.get_mode(db),
        "has_official": cs.published(db, "official") is not None,
        "has_custom": cs.published(db, "custom") is not None,
        "tables": {k: _matrix(db, k) for k in cs.KINDS},
        "platform_names": PLATFORM_NAMES, "platforms": PLATFORMS, "archs": ARCHS, "formats": FORMATS,
        "update_problem": cs.update_url_problem(), "public_url_setting": get_settings().public_url,
        "update_url": cs.update_base_url(db), "update_key": update_signing.public_key_b64(),
        "official_notice": _official_notice(db),
        "next_versions": nexts, "next_hint": nexts[0] if XYZ_RE.match(nexts[0].split("+")[0]) else "",
        "delivery_mode": cd.get_mode(db), "nginx_prefix": cd.nginx_prefix(db), "apache_dir": cd.apache_dir(db),
        "max_mb": get_settings().client_upload_max_mb, "error": error,
    }, status)


def _fail(request: Request, db: Session, exc, status: int = 400):
    db.rollback()
    return _page(request, db, exc, status)


# ---------------------------------------------------------------- existing pages

@router.get("")
def client_page(request: Request, db: Session = Depends(get_db)):
    return _page(request, db)


@router.get("/" + client_config.ZIP_NAME)
def client_zip(request: Request, db: Session = Depends(get_db)):
    audit(db, request, _me(request), "download_installer")
    db.commit()
    if cs.get_mode(db) == "custom":   # the zip with the rebuilt Windows client
        rel = cs.published(db, "custom")
        for fmt in ("exe", "msi"):   # the 64 bit exe first, then the msi if that's all there is
            f = next((x for x in rel.files if x.platform == "windows" and x.format == fmt
                      and (fmt == "msi" or x.arch == "x86_64")), None) if rel else None
            if f is not None and cs.file_path(rel, f).is_file():
                return cd.send_file(request, cs.cached_zip(rel, f), f.file_name + ".zip")
        return redirect("/admin/client?m=client_no_windows")   # never hand out the GitHub script in this mode
    mode = "hosted" if cs.get_mode(db) == "hosted" else "official"
    try:
        data = client_config.installer_zip(db, mode=mode)
    except cs.StoreError:
        data = client_config.installer_zip()  # hosted file removed meanwhile: fall back to the GitHub script
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{client_config.ZIP_NAME}"'})


@router.post("/download")
def client_download_toggle(request: Request, enable: str = Form(""), db: Session = Depends(get_db)):
    client_config.set_download_enabled(db, bool(enable))
    audit(db, request, _me(request), "download_enabled" if enable else "download_disabled")
    db.commit()
    return redirect("/admin/client?m=" + ("dl_on" if enable else "dl_off"))


# ---------------------------------------------------------------- mode

@router.post("/mode")
def set_mode(request: Request, mode: str = Form(""), db: Session = Depends(get_db)):
    try:
        cs.set_mode(db, mode)
    except cs.StoreError as e:
        return _fail(request, db, e)
    audit(db, request, _me(request), "client_mode", mode)
    db.commit()
    return redirect("/admin/client?m=client_mode#mode")


# ---------------------------------------------------------------- upload

@router.get("/parse")
def parse(request: Request, name: str = "", kind: str = "", db: Session = Depends(get_db)):
    """What the upload form guesses from a file name."""
    info = cs.parse_name(name[:300])
    info["next_version"] = ""
    if kind == "custom" and info["version"]:
        # a version that already carries its build is kept as written; a bare X.Y.Z gets the next free build
        info["next_version"] = (info["version"] if "+" in info["version"]
                                else cs.next_custom_version(db, info["version"]))
    return JSONResponse(info)


def _json_error(request: Request, exc, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": i18n.localize(exc, lang_of(request))}, status_code=status)


@router.put("/upload")
async def upload(request: Request, kind: str = "", version: str = "", platform: str = "", arch: str = "",
                 format: str = "", name: str = "", db: Session = Depends(get_db)):
    """The raw request body is the file. It goes to disk in pieces, never through memory or /tmp."""
    fmt = format.lower()
    if kind not in cs.KINDS or platform not in PLATFORMS or arch not in ARCHS or fmt not in FORMATS:
        return _json_error(request, Text("Choose a valid kind, system, architecture and format."))
    limit = get_settings().client_upload_max_mb * 1024 * 1024
    too_big = Text("The file is larger than the limit of {mb} MB. Raise CLIENT_UPLOAD_MAX_MB, and the limit "
                   "of your proxy, if you need bigger files.", mb=get_settings().client_upload_max_mb)
    try:
        if int(request.headers.get("content-length", "0")) > limit:
            return _json_error(request, too_big, 413)
    except ValueError:
        pass
    incoming = Path(get_settings().clients_dir) / ".incoming"
    incoming.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = incoming / secrets.token_hex(16)
    try:
        size, head, digest = 0, b"", hashlib.sha256()
        try:
            with open(tmp, "wb") as out:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > limit:
                        return _json_error(request, too_big, 413)
                    if len(head) < 16:
                        head = (head + chunk)[:16]
                    digest.update(chunk)
                    out.write(chunk)
        except ClientDisconnect:
            return _json_error(request, Text("The upload was interrupted. Try again."))
        if size == 0:
            return _json_error(request, Text("The file is empty."))
        if not cs.sniff_ok(fmt, head) or (fmt == "dmg" and not cs.dmg_ok(tmp)):
            return _json_error(request, Text("The content of the file doesn't match the {format} format.",
                                             format=fmt))
        user = _me(request)
        try:
            f = cs.add_file(db, kind, version, platform, arch, fmt, name, tmp, size, digest.hexdigest(), user.username)
            audit(db, request, user, "client_upload", f"{kind} {version.strip()} {f.file_name} {size} {f.sha256}")
            db.commit()
        except cs.StoreError as e:
            db.rollback()
            return _json_error(request, e)
        events.emit("client_uploaded", kind=kind, version=version.strip(), file=f.file_name)
        return JSONResponse({"ok": True})
    finally:
        tmp.unlink(missing_ok=True)   # normally already moved; this catches every failure path


# ---------------------------------------------------------------- versions

@router.post("/release/{pk}/publish")
def release_publish(pk: int, request: Request, db: Session = Depends(get_db)):
    try:
        cs.publish(db, pk)
    except cs.StoreError as e:
        return _fail(request, db, e)
    rel = db.get(ClientRelease, pk)
    audit(db, request, _me(request), "client_publish", f"{rel.kind} {rel.release_id}")
    db.commit()
    events.emit("client_published", kind=rel.kind, release_id=rel.release_id)
    return redirect("/admin/client?m=client_published#versions")


@router.post("/release/{pk}/delete")
def release_delete(pk: int, request: Request, db: Session = Depends(get_db)):
    rel = db.get(ClientRelease, pk)
    detail = f"{rel.kind} {rel.release_id}" if rel else str(pk)
    try:
        cs.delete_release(db, pk)
    except cs.StoreError as e:
        return _fail(request, db, e)
    audit(db, request, _me(request), "client_release_delete", detail)
    db.commit()
    return redirect("/admin/client?m=client_release_deleted#versions")


@router.post("/file/{pk}/delete")
def file_delete(pk: int, request: Request, db: Session = Depends(get_db)):
    f = db.get(ClientFile, pk)
    detail = f"{f.release.kind} {f.release.release_id} {f.file_name}" if f else str(pk)
    try:
        cs.delete_file(db, pk)
    except cs.StoreError as e:
        return _fail(request, db, e)
    audit(db, request, _me(request), "client_file_delete", detail)
    db.commit()
    return redirect("/admin/client?m=client_file_deleted#versions")


@router.post("/official/fetch")
def official_fetch(request: Request, db: Session = Depends(get_db)):
    """Mirrors the latest official release from GitHub (verified, unpublished)."""
    user = _me(request)
    try:
        rel = official_mirror.fetch_latest(db, user.username)
    except cs.StoreError as e:
        db.rollback()
        audit(db, request, user, "client_official_fetch", "fail: " + str(e))
        db.commit()
        return _page(request, db, e, 400)
    audit(db, request, user, "client_official_fetch", f"ok {rel.version} {len(rel.files)} files")
    db.commit()
    return redirect("/admin/client?m=client_official_fetched#versions")


# ---------------------------------------------------------------- update server

@router.post("/update-token/rotate")
def token_rotate(request: Request, db: Session = Depends(get_db)):
    cs.rotate_update_token(db)
    audit(db, request, _me(request), "client_update_token_rotate")
    db.commit()
    return redirect("/admin/client?m=client_token_rotated#updates")


@router.post("/update-key/rotate")
def key_rotate(request: Request, db: Session = Depends(get_db)):
    update_signing.rotate_key()
    rel = cs.published(db, "custom")
    if rel:
        cs.write_metadata(db, rel, cs.update_base_url(db))   # sign the metadata again with the new key
    audit(db, request, _me(request), "client_update_key_rotate")
    db.commit()
    events.emit("client_update_key_rotated")
    return redirect("/admin/client?m=client_key_rotated#updates")


# ---------------------------------------------------------------- file delivery

def _delivery_value(mode: str, nginx_prefix: str, apache_dir: str) -> str:
    return nginx_prefix if mode == "nginx" else apache_dir


@router.post("/delivery")
def delivery_set(request: Request, mode: str = Form(""), nginx_prefix: str = Form(""), apache_dir: str = Form(""),
                 db: Session = Depends(get_db)):
    try:
        if mode not in cd.MODES:
            raise UserError("Unknown delivery mode.")
        cd.set_delivery(db, mode, _delivery_value(mode, nginx_prefix, apache_dir))
    except UserError as e:
        return _fail(request, db, e)
    audit(db, request, _me(request), "client_delivery_set", mode)
    db.commit()
    return redirect("/admin/client?m=client_delivery_set#delivery")


@router.post("/delivery/test")
def delivery_test(request: Request, mode: str = Form(""), nginx_prefix: str = Form(""), apache_dir: str = Form(""),
                  db: Session = Depends(get_db)):
    if mode not in ("nginx", "apache"):
        return _fail(request, db, UserError("Choose nginx or Apache to run the test."))
    ok, msg = cd.run_proxy_test(db, mode, _delivery_value(mode, nginx_prefix, apache_dir))
    audit(db, request, _me(request), "client_delivery_test", f"{mode} {'ok' if ok else 'fail: ' + str(msg)}")
    db.commit()
    if not ok:
        return _page(request, db, msg, 400)
    return redirect("/admin/client?m=client_delivery_tested#delivery")
