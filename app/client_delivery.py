"""Sends a stored client file to the browser or the RustDesk client.

Three delivery modes: "panel" (the application streams the file), "nginx" (X-Accel-Redirect) and
"apache" (X-Sendfile). The proxy modes can only be switched on after a probe succeeded."""
from __future__ import annotations

import mimetypes
import os
import secrets
import time
from pathlib import Path
from urllib.parse import quote

import httpx
from fastapi import Request
from fastapi.responses import FileResponse, Response

from . import events, validate
from .config import get_settings
from .db import SessionLocal
from .i18n import Text, UserError
from .settings_store import get_value, put_value

MODES = ("panel", "nginx", "apache")
MODE_KEY, NGINX_KEY, APACHE_KEY = "clients.delivery", "clients.nginx_prefix", "clients.apache_dir"
PROBE_KEY, TEST_OK_KEY = "clients.delivery_probe", "clients.delivery_test_ok"
DEFAULT_NGINX_PREFIX = "/rustfox-clients-internal/"
TEST_VALID_SECONDS = 600
PROBE_DIR = ".probe"


def http_client() -> httpx.Client:
    """The client the probe uses to call the panel through PUBLIC_URL. Tests replace it."""
    return httpx.Client(timeout=15, follow_redirects=False)


# ---- settings ---------------------------------------------------------------------------------

def get_mode(db) -> str:
    mode = get_value(db, MODE_KEY)
    return mode if mode in MODES else "panel"


def nginx_prefix(db) -> str:
    return get_value(db, NGINX_KEY) or DEFAULT_NGINX_PREFIX


def apache_dir(db) -> str:
    return get_value(db, APACHE_KEY)


def active(db) -> tuple[str, str]:
    """(mode, value) where value is the nginx prefix or the Apache directory."""
    mode = get_mode(db)
    return mode, {"nginx": nginx_prefix, "apache": apache_dir}.get(mode, lambda _db: "")(db)


def validate_value(mode: str, value: str) -> str:
    """Returns the cleaned prefix/directory or raises UserError."""
    value = value.strip()
    if "|" in value or ".." in value or not value.isascii() or not value.isprintable():
        raise UserError("That path contains characters that aren't allowed.")
    if mode == "nginx":
        if not (value.startswith("/") and value.endswith("/")):
            raise UserError("The nginx location must start and end with a slash, for example /rustfox-clients-internal/.")
    elif mode == "apache":
        if not value.startswith("/"):
            raise UserError("The Apache directory must be an absolute path, for example /opt/rustfox-admincp/data/clients.")
        value = value.rstrip("/") or "/"
    else:
        raise UserError("Unknown delivery mode.")
    return value


def tested_recently(db, mode: str, value: str) -> bool:
    parts = get_value(db, TEST_OK_KEY).rsplit("|", 2)
    if len(parts) != 3 or not validate.digits(parts[2]):
        return False
    return parts[0] == mode and parts[1] == value and 0 <= time.time() - int(parts[2]) < TEST_VALID_SECONDS


def set_delivery(db, mode: str, value: str = "") -> None:
    """Switches the mode. Proxy modes need a successful probe of the same configuration in the last 10 minutes."""
    if mode == "panel":
        put_value(db, MODE_KEY, "panel")
        db.commit()
        return
    value = validate_value(mode, value)
    if not tested_recently(db, mode, value):
        raise UserError("Run the test first: this setting can only be turned on after a test that succeeded "
                        "in the last 10 minutes.")
    put_value(db, MODE_KEY, mode)
    put_value(db, NGINX_KEY if mode == "nginx" else APACHE_KEY, value)
    db.commit()


# ---- sending ----------------------------------------------------------------------------------

def _disposition(name: str, as_attachment: bool) -> str:
    kind = "attachment" if as_attachment else "inline"
    fallback = "".join(c if c.isascii() and c.isprintable() and c not in '"\\' else "_" for c in name)
    out = f'{kind}; filename="{fallback}"'
    if fallback != name:
        out += f"; filename*=UTF-8''{quote(name, safe='')}"
    return out


def _relative(path: Path) -> str | None:
    root = Path(get_settings().clients_dir)
    for a, b in ((path, root), (path.resolve(), root.resolve())):
        try:
            return a.relative_to(b).as_posix()
        except ValueError:
            continue
    return None


def send_file(request: Request, path: Path, download_name: str, *, as_attachment: bool = True,
              delivery: tuple[str, str] | None = None) -> Response:
    """Sends a file in the active delivery mode (or in `delivery`, which the probe uses to test one)."""
    if delivery is None:
        with SessionLocal() as db:
            delivery = active(db)
    mode, value = delivery
    rel = _relative(path) if mode in ("nginx", "apache") else None
    if rel is None:   # panel mode, or a file outside CLIENTS_DIR that a proxy could not serve
        return FileResponse(path, filename=download_name,
                            content_disposition_type="attachment" if as_attachment else "inline")
    if mode == "nginx":
        header = ("X-Accel-Redirect", value + "/".join(quote(p, safe="") for p in rel.split("/")))
    else:
        header = ("X-Sendfile", value.rstrip("/") + "/" + rel)
    return Response(b"", headers={
        header[0]: header[1],
        "Content-Type": mimetypes.guess_type(download_name)[0] or "application/octet-stream",
        "Content-Disposition": _disposition(download_name, as_attachment),
        "Cache-Control": "no-store",
    })


# ---- probe ------------------------------------------------------------------------------------

def probe_setting(db) -> tuple[str, str] | None:
    mode, _, value = get_value(db, PROBE_KEY).partition("|")
    return (mode, value) if mode in ("nginx", "apache") and value else None


def run_proxy_test(db, mode: str, prefix_or_dir: str) -> tuple[bool, Text]:
    """Asks the panel for a random file through PUBLIC_URL (so through the proxy) and compares the bytes."""
    try:
        value = validate_value(mode, prefix_or_dir)
    except UserError as e:
        return False, e.text
    folder = Path(get_settings().clients_dir) / PROBE_DIR
    folder.mkdir(parents=True, exist_ok=True, mode=0o755)
    name = secrets.token_hex(16) + ".bin"
    probe = folder / name
    data = os.urandom(4096)
    ok, msg = False, Text("The test failed.")
    fail = {"reason": "test_failed"}
    try:
        probe.write_bytes(data)
        probe.chmod(0o644)
        put_value(db, PROBE_KEY, f"{mode}|{value}")
        db.commit()
        url = f"{get_settings().public_url.rstrip('/')}/clients/probe/{name}"
        try:
            with http_client() as http:
                r = http.get(url)
        except httpx.HTTPError as e:
            msg = Text("The panel couldn't reach itself at {url}: {error}", url=get_settings().public_url, error=str(e))
            fail = {"reason": "test_unreachable", "detail": e.__class__.__name__}
        else:
            if r.status_code == 200 and r.content == data:
                ok, msg = True, Text("The test passed: the proxy delivered the file correctly.")
            elif r.status_code != 200:
                msg = Text("The test file request failed with status {status}. Check the proxy configuration.",
                           status=r.status_code)
                fail = {"reason": "test_status", "detail": str(r.status_code)}
            else:
                msg = Text("The proxy didn't deliver the test file (the content came back empty or different). "
                           "Check the location or directory and the proxy configuration.")
                fail = {"reason": "test_content"}
    finally:
        put_value(db, PROBE_KEY, None)
        probe.unlink(missing_ok=True)
        try:
            folder.rmdir()
        except OSError:
            pass
        if ok:
            put_value(db, TEST_OK_KEY, f"{mode}|{value}|{int(time.time())}")
        else:
            put_value(db, TEST_OK_KEY, None)
            events.emit("delivery.test_failed", db, mode=mode, **fail)
        db.commit()
    return ok, msg
