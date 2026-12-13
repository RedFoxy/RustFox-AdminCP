"""Public /download page: whoever has the OTP code shown in the admin panel gets the right client.

After the code, a 15-minute grant (only its hash is stored) lets the page auto-start the download for the
visitor's system and offer buttons for the other systems the active distribution mode has."""
from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from . import client_config, client_delivery, client_store as cs, events, i18n, ipguard, turnstile
from .config import get_settings
from .db import get_db, utcnow
from .models import ClientFile, DownloadGrant
from .security import record_attempt
from .web import audit, client_ip, lang_of, pre_ok, render, render_with_pre

router = APIRouter()

GRANT_MINUTES = 15
GITHUB_LATEST = "https://github.com/rustdesk/rustdesk/releases/latest"
NO_STORE = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex"}
SYSTEM_NAMES = {"windows": i18n.N_("Windows"), "macos": i18n.N_("macOS"), "linux": i18n.N_("Linux"),
                "android": i18n.N_("Android")}
_LABELS = {
    ("windows", "exe"): i18n.N_("Windows 64 bit"), ("windows", "msi"): i18n.N_("Windows (MSI)"),
    ("linux", "deb"): i18n.N_("Linux .deb"), ("linux", "rpm"): i18n.N_("Linux .rpm"),
    ("linux", "appimage"): i18n.N_("Linux AppImage"), ("linux", "flatpak"): i18n.N_("Linux Flatpak"),
    ("android", "apk"): i18n.N_("Android"),
}
_LABEL_WIN32 = i18n.N_("Windows 32 bit")
_LABEL_MAC = {"aarch64": i18n.N_("macOS Apple Silicon"), "x86_64": i18n.N_("macOS Intel")}
_LABEL_FALLBACK = {"macos": i18n.N_("macOS"), "windows": i18n.N_("Windows"), "linux": i18n.N_("Linux"),
                   "android": i18n.N_("Android")}
_LINUX_ORDER = ("deb", "rpm", "appimage")


# ---- grants -----------------------------------------------------------------------------------

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_grant(db: Session, ip: str) -> str:
    """Stores a 15-minute grant and returns its token (only the SHA-256 reaches the database)."""
    token = secrets.token_urlsafe(32)
    db.add(DownloadGrant(token_hash=_hash(token), expires_at=utcnow() + timedelta(minutes=GRANT_MINUTES), ip=ip[:64]))
    db.flush()
    return token


def grant_ok(db: Session, token: str) -> bool:
    if not token or len(token) > 200:
        return False
    row = db.query(DownloadGrant).filter(DownloadGrant.token_hash == _hash(token)).first()
    return row is not None and row.expires_at > utcnow()


# ---- system and offers ------------------------------------------------------------------------

def detect_os(user_agent: str) -> str | None:
    ua = (user_agent or "").lower()
    if "iphone" in ua or "ipad" in ua or "ipod" in ua:
        return None
    if "android" in ua:
        return "android"
    if "windows" in ua:
        return "windows"
    if "macintosh" in ua or "mac os x" in ua:
        return "macos"
    if "linux" in ua or "x11" in ua:
        return "linux"
    return None


def _label(f: ClientFile, _) -> str:
    if f.platform == "macos":
        key = _LABEL_MAC.get(f.arch) or _LABEL_FALLBACK["macos"]
    elif (f.platform, f.format, f.arch) == ("windows", "exe", "x86"):
        key = _LABEL_WIN32
    else:
        key = _LABELS.get((f.platform, f.format)) or _LABEL_FALLBACK.get(f.platform, f.platform)
    return _(key)


def _pick_defaults(files: list[ClientFile]) -> set[int]:
    """One default file per system: the most common architecture and format."""
    out: set[int] = set()
    for platform in ("windows", "macos", "linux", "android"):
        group = [f for f in files if f.platform == platform]
        if not group:
            continue

        def rank(f: ClientFile):
            arch_rank = {"windows": ("x86_64",), "macos": ("aarch64",),
                         "android": ("universal", "aarch64")}.get(platform, ("x86_64", "universal"))
            fmt_rank = {"windows": ("exe",), "linux": _LINUX_ORDER}.get(platform, ())
            return (arch_rank.index(f.arch) if f.arch in arch_rank else len(arch_rank), f.format not in fmt_rank,
                    fmt_rank.index(f.format) if f.format in fmt_rank else 0, f.id)
        group.sort(key=rank)
        best = group[0]
        out.add(best.id)
    return out


def _file_offers(files: list[ClientFile], _, zipped_windows: bool) -> list[dict]:
    defaults = _pick_defaults(files)
    out = []
    for f in sorted(files, key=lambda x: (("windows", "macos", "linux", "android").index(x.platform)
                                          if x.platform in SYSTEM_NAMES else 9, x.format, x.arch, x.id)):
        out.append({"id": f"f{f.id}", "label": _label(f, _), "platform": f.platform, "default": f.id in defaults,
                    "kind": "file", "file_id": f.id,
                    "zip": zipped_windows and f.platform == "windows" and f.format in ("exe", "msi"),
                    "arch": f.arch})
    # the same label twice (e.g. deb for two architectures): tell them apart
    seen: dict[str, int] = {}
    for o in out:
        seen[o["label"]] = seen.get(o["label"], 0) + 1
    for o in out:
        if seen[o["label"]] > 1:
            o["label"] = f'{o["label"]} ({o["arch"]})'
    return out


def offers(db: Session, mode: str, _=None) -> list[dict]:
    """What the active mode can give right now. Ids are opaque and resolved again on every download."""
    _ = _ or i18n.translator(i18n.SOURCE)
    out: list[dict] = []
    if mode == "custom":
        rel = cs.published(db, "custom")
        return _file_offers(list(rel.files), _, True) if rel else []
    config = {"id": "config", "label": _("Server configuration"), "platform": "any", "default": False,
              "kind": "config"}
    if mode == "hosted":
        try:
            client_config.hosted_source(db)
        except cs.StoreError:
            return []   # the published official release lost its Windows file
        out.append({"id": "script", "label": _("Windows 64 bit"), "platform": "windows", "default": True,
                    "kind": "zip_script"})
        rel = cs.published(db, "official")
        files = [f for f in rel.files if f.platform != "windows"] if rel else []
        out += _file_offers(files, _, False)
    else:
        out.append({"id": "script", "label": _("Windows 64 bit"), "platform": "windows", "default": True,
                    "kind": "zip_script"})
        for platform, key in (("macos", "macOS"), ("linux", "Linux"), ("android", "Android")):
            out.append({"id": f"gh-{platform}", "label": _(key), "platform": platform, "default": False,
                        "kind": "github", "url": GITHUB_LATEST})
    out.append(config)
    return out


# ---- pages ------------------------------------------------------------------------------------

def _page(request: Request, db: Session, error: str = "", status: int = 200):
    resp = render_with_pre(request, "download.html", {
        "error": error, "site_key": get_settings().turnstile_site_key, "action": turnstile.DOWNLOAD_ACTION,
        "enabled": client_config.download_enabled(db),
    }, status)
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


def _files_page(request: Request, ctx: dict, status: int = 200):
    resp = render(request, "download_files.html", ctx, status)
    resp.headers.update(NO_STORE)
    resp.delete_cookie(get_settings().pre_cookie, path="/")
    return resp


@router.get(client_config.DOWNLOAD_PATH)
def download_form(request: Request, db: Session = Depends(get_db)):
    return _page(request, db)


@router.post(client_config.DOWNLOAD_PATH)
async def download_submit(
    request: Request,
    code: str = Form("", max_length=12),
    pre: str = Form("", max_length=100),
    cf_token: str = Form("", alias="cf-turnstile-response", max_length=4096),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    if not pre_ok(request, pre):
        return _page(request, db, "This page expired, please try again.", 400)
    if not client_config.download_enabled(db):
        return _page(request, db, status=404)
    if not await turnstile.verify(cf_token, ip, turnstile.DOWNLOAD_ACTION):
        record_attempt(db, "download", "", ip, False, "captcha")
        db.commit()
        return _page(request, db, "The anti-bot check didn't pass, please try again.", 400)
    _ = i18n.translator(lang_of(request))
    items = offers(db, cs.get_mode(db), _)
    if not items:
        # nothing to hand out right now: don't burn the code, the friendly page says what to do
        if not client_config.otp_valid(db, code):
            record_attempt(db, "download", "", ip, False, "bad_code")
            if ipguard.notice_allowed():
                events.emit("security.download_code_failed", db, ip=ip)
            db.commit()
            return _page(request, db, "Wrong or expired code: ask the person helping you for a new one.", 400)
        return _files_page(request, {"expired": False, "offers": [], "config": None, "auto": "", "system": "",
                                     "minutes": GRANT_MINUTES, "script": client_config.SCRIPT_NAME,
                                     "has_script": False, "has_github": False, "has_zip": False,
                                     "config_string": ""})
    if not client_config.check_and_consume_otp(db, code):
        record_attempt(db, "download", "", ip, False, "bad_code")
        if ipguard.notice_allowed():
            events.emit("security.download_code_failed", db, ip=ip)
        db.commit()
        return _page(request, db, "Wrong or expired code: ask the person helping you for a new one.", 400)
    record_attempt(db, "download", "", ip, True, "download")
    ua = request.headers.get("user-agent", "")
    audit(db, request, None, "public_download", ua[:200])
    token = create_grant(db, ip)
    db.commit()
    system = detect_os(ua)
    auto = next((o for o in items if o["platform"] == system and o["default"] and o["kind"] != "github"), None)
    for o in items:
        o["url"] = o.get("url") or f"{client_config.DOWNLOAD_PATH}/file/{token}/{o['id']}"
    return _files_page(request, {
        "offers": [o for o in items if o["kind"] != "config"],
        "config": next((o for o in items if o["kind"] == "config"), None),
        "config_string": client_config.encode(client_config.server_config()),
        "auto": auto["url"] if auto else "", "system": _(SYSTEM_NAMES[system]) if auto else "",
        "minutes": GRANT_MINUTES, "script": client_config.SCRIPT_NAME,
        "has_script": any(o["kind"] == "zip_script" for o in items),
        "has_github": any(o["kind"] == "github" for o in items),
        "has_zip": any(o["kind"] == "zip_script" or o.get("zip") for o in items),
        "expired": False,
    })


@router.get(client_config.DOWNLOAD_PATH + "/file/{token}/{offer_id}")
def download_file(token: str, offer_id: str, request: Request, db: Session = Depends(get_db)):
    if not client_config.download_enabled(db) or not grant_ok(db, token):
        return _files_page(request, {"expired": True}, 410)
    mode = cs.get_mode(db)
    offer = next((o for o in offers(db, mode) if o["id"] == offer_id), None)
    if offer is None or offer["kind"] not in ("zip_script", "file"):
        return Response("Not found", 404, headers=NO_STORE)
    if offer["kind"] == "zip_script":
        try:
            data = client_config.installer_zip(db, mode="hosted" if mode == "hosted" else "official")
        except cs.StoreError:
            return Response("Not found", 404, headers=NO_STORE)
        resp = Response(data, media_type="application/zip", headers={
            **NO_STORE, "Content-Disposition": f'attachment; filename="{client_config.ZIP_NAME}"'})
    else:
        f = db.get(ClientFile, offer["file_id"])
        rel = f.release if f else None
        if f is None or not cs.file_path(rel, f).is_file():
            return Response("Not found", 404, headers=NO_STORE)
        if offer["zip"]:
            path, name = cs.cached_zip(rel, f), f.file_name + ".zip"
        else:
            path, name = cs.file_path(rel, f), f.file_name
        resp = client_delivery.send_file(request, path, name)
        resp.headers.update(NO_STORE)
    audit(db, request, None, "public_download", f"offer={offer_id}")
    db.commit()
    return resp
