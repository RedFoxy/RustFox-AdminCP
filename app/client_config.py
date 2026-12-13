"""Server configuration string (RustDesk's "Export/Import config" format)
and the Windows installer script."""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import secrets
import time
import zipfile
from urllib.parse import quote

from . import client_store
from .config import get_settings
from .i18n import N_, default_language, translator
from .settings_store import get_value as _get, put_value as _put
from .validate import ASCII_DIGITS


def server_config() -> dict:
    s = get_settings()
    return {"host": s.id_server, "relay": s.relay_server, "api": s.public_url, "key": s.read_public_key()}


def encode(cfg: dict) -> str:
    # flutter/lib/common.dart ServerConfig.encode: compact JSON -> URL-safe base64 with padding -> reversed
    js = json.dumps({k: cfg.get(k, "") for k in ("host", "relay", "api", "key")}, separators=(",", ":"))
    return base64.urlsafe_b64encode(js.encode()).decode()[::-1]


def decode(text: str) -> dict:
    b = text.strip()[::-1]
    b += "=" * (-len(b) % 4)
    return json.loads(base64.urlsafe_b64decode(b))


def config_string() -> str:
    return encode(server_config())


_PS1_HEAD = r"""# Installs RustDesk (official signed build) and connects it to the server __HOST__
# Based on the official deployment script (rustdesk.com/docs, client-deployment).
$ErrorActionPreference = 'Stop'
$log = Join-Path $env:TEMP 'install-rustdesk.log'
Start-Transcript -Path $log -Force | Out-Null
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $cfg = '__CFG__'
  $dir = Join-Path $env:ProgramFiles 'RustDesk'
  $exe = Join-Path $dir 'rustdesk.exe'
  if (-not (Test-Path $exe)) {
"""

_PS1_DOWNLOAD_GITHUB = r"""    Write-Host '__T_DOWNLOADING__'
    $rel = Invoke-RestMethod -UseBasicParsing 'https://api.github.com/repos/rustdesk/rustdesk/releases/latest'
    $asset = $rel.assets | Where-Object { $_.name -match '^rustdesk-[0-9.]+-x86_64\.exe$' } | Select-Object -First 1
    if (-not $asset) { throw '__T_NO_ASSET__' }
    $tmp = Join-Path $env:TEMP $asset.name
    Invoke-WebRequest -UseBasicParsing $asset.browser_download_url -OutFile $tmp
"""

_PS1_DOWNLOAD_HOSTED = r"""    Write-Host '__T_DOWNLOADING_HOSTED__'
    $url = '__URL__'
    $sha = '__SHA__'
    $tmp = Join-Path $env:TEMP ([IO.Path]::GetFileName($url))
    Invoke-WebRequest -UseBasicParsing $url -OutFile $tmp
    if ((Get-FileHash $tmp -Algorithm SHA256).Hash -ne $sha) { Remove-Item $tmp; throw '__T_BAD_HASH__' }
"""

_PS1_TAIL = r"""    $sig = Get-AuthenticodeSignature $tmp
    if ($sig.Status -ne 'Valid') { Remove-Item $tmp; throw ('__T_BAD_SIG__ ' + $sig.Status) }
    Write-Host ('__T_GOOD_SIG__ ' + $sig.SignerCertificate.Subject)
    Write-Host '__T_INSTALLING__'
    # no -Wait: RustDesk starts the service and tray icon as child processes and -Wait would hang
    Start-Process $tmp -ArgumentList '--silent-install'
    for ($i = 0; $i -lt 90 -and -not (Test-Path $exe); $i++) { Start-Sleep 2 }
    if (-not (Test-Path $exe)) { throw '__T_NOT_DONE__' }
    Start-Sleep 20
  }
  $svc = Get-Service -Name 'RustDesk' -ErrorAction SilentlyContinue
  if (-not $svc) {
    Write-Host '__T_SERVICE__'
    Start-Process $exe -ArgumentList '--install-service'
    Start-Sleep 20
    $svc = Get-Service -Name 'RustDesk' -ErrorAction SilentlyContinue
  }
  for ($i = 0; $svc -and $svc.Status -ne 'Running' -and $i -lt 12; $i++) {
    Start-Service 'RustDesk' -ErrorAction SilentlyContinue; Start-Sleep 5; $svc.Refresh()
  }
  Write-Host ('__T_SERVICE_STATUS__ ' + $svc.Status)
  Write-Host '__T_CONFIGURING__'
  Push-Location $dir
  for ($i = 0; $i -lt 3; $i++) {
    .\rustdesk.exe --config $cfg | Out-Host
    Start-Sleep 3
  }
  $id = (.\rustdesk.exe --get-id | Out-String).Trim()
  Pop-Location
  Write-Host ''
  Write-Host '======================================'
  Write-Host (' __T_DONE__ ' + $id)
  Write-Host '======================================'
} catch {
  Write-Host ''
  Write-Host ('__T_ERROR__ ' + $_.Exception.Message) -ForegroundColor Red
  Write-Host ('__T_DETAILS__ ' + $log)
} finally {
  Stop-Transcript | Out-Null
}
Read-Host '__T_PRESS_ENTER__'
"""

_PS1 = _PS1_HEAD + _PS1_DOWNLOAD_GITHUB + _PS1_TAIL
_PS1_HOSTED = _PS1_HEAD + _PS1_DOWNLOAD_HOSTED + _PS1_TAIL

# Installer messages, written in the site's default language (the person installing usually has no account).
_PS1_TEXTS = {
    "DOWNLOADING": N_("Downloading RustDesk from GitHub..."),
    "DOWNLOADING_HOSTED": N_("Downloading RustDesk from the support server..."),
    "BAD_HASH": N_("The downloaded file is damaged or not the expected one"),
    "NO_ASSET": N_("Installer not found in the release"),
    "BAD_SIG": N_("Invalid digital signature:"),
    "GOOD_SIG": N_("Valid signature:"),
    "INSTALLING": N_("Installing (about 30 seconds)..."),
    "NOT_DONE": N_("The installation didn't finish"),
    "SERVICE": N_("Installing the service..."),
    "SERVICE_STATUS": N_("RustDesk service:"),
    "CONFIGURING": N_("Connecting to your support server..."),
    "DONE": N_("Done. This computer's ID is:"),
    "ERROR": N_("ERROR:"),
    "DETAILS": N_("Details in the file"),
    "PRESS_ENTER": N_("Press Enter to close"),
}


def _ps_quote(text: str) -> str:
    """Text safe inside a PowerShell single-quoted string (no line breaks, ' doubled)."""
    text = "".join(ch for ch in text if ch >= " ")
    return text.replace("'", "''").replace("‘", "''").replace("’", "''")


def windows_ps1(hosted: tuple[str, str] | None = None) -> str:
    """The installer script. `hosted` is (url, sha256) of the official exe served by the panel."""
    _ = translator(default_language())
    out = (_PS1 if hosted is None else _PS1_HOSTED.replace("__URL__", _ps_quote(hosted[0]))
           .replace("__SHA__", _ps_quote(hosted[1]))).replace("__CFG__", config_string()).replace("__HOST__", get_settings().id_server)
    for key, msg in _PS1_TEXTS.items():
        out = out.replace(f"__T_{key}__", _ps_quote(_(msg)))
    return out


def windows_script(hosted: tuple[str, str] | None = None) -> str:
    """A .cmd file that elevates itself and runs the encoded PowerShell script (no policy changes needed)."""
    # compact (no comments/indentation): a cmd.exe line is limited to 8191 characters
    compact = "\n".join(ln.strip() for ln in windows_ps1(hosted).splitlines()
                         if ln.strip() and not ln.strip().startswith("#"))
    enc = base64.b64encode(compact.encode("utf-16-le")).decode()
    return (
        "@echo off\r\n"
        "rem Installs RustDesk and configures it for " + get_settings().id_server + "\r\n"
        "net session >nul 2>&1 || (powershell -NoProfile -Command \"Start-Process -Verb RunAs -FilePath '%~f0'\" & exit /b)\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + enc + "\r\n"
    )


SCRIPT_NAME = "install-rustdesk.cmd"


def readme_text(hosted: bool = False) -> str:
    _ = translator(default_language())
    lines = [
        _("Installing RustDesk for remote support"),
        "=" * 40,
        "",
        "1. " + _("Extract this archive (right click -> Extract all)."),
        "2. " + _("Double-click {file} and accept the administrator prompt.", file=SCRIPT_NAME),
        "3. " + (_("The script downloads the official RustDesk from the support server, checks its checksum and "
                   "digital signature, installs it and connects it to the server {host}.",
                   host=get_settings().id_server) if hosted else
                 _("The script downloads the official RustDesk from GitHub, checks its digital signature, "
                   "installs it and connects it to the server {host}.", host=get_settings().id_server)),
        "4. " + _("When it's done, tell the person helping you the ID it shows."),
        "",
    ]
    return "\r\n".join(lines)


ZIP_NAME = "install-rustdesk.zip"


def hosted_source(db) -> tuple[str, str]:
    """(url, sha256) of the Windows x86_64 exe in the published official release."""
    rel = client_store.published(db, "official")
    f = next((x for x in rel.files if (x.platform, x.arch, x.format) == ("windows", "x86_64", "exe")),
             None) if rel else None
    if f is None:
        raise client_store.StoreError("The published official release needs a Windows x86_64 exe file for this mode.")
    return f"{get_settings().public_url.rstrip('/')}/clients/official/{quote(rel.version)}/{quote(f.file_name)}", f.sha256


def installer_zip(db=None, mode: str = "official") -> bytes:
    hosted = hosted_source(db) if mode == "hosted" else None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(SCRIPT_NAME, windows_script(hosted))
        z.writestr("README.txt", "\ufeff" + readme_text(hosted is not None))  # BOM so Notepad opens it as UTF-8
    return buf.getvalue()


# ---------------------------------------------------------------- public download with an OTP code
# A 6-digit code derived from a server secret: it changes every OTP_PERIOD seconds
# (the previous period's code also works) and after every successful download (single use).

SECRET_KEY = "download_otp_secret"
GEN_KEY = "download_otp_gen"
DOWNLOAD_PATH = "/download"
OLD_DOWNLOAD_PATH = "/scarica"  # kept so links sent before 2026.12.3 keep working
OTP_PERIOD = 600


def download_enabled(db) -> bool:
    return bool(_get(db, SECRET_KEY))


def set_download_enabled(db, enabled: bool) -> None:
    _put(db, SECRET_KEY, secrets.token_hex(32) if enabled else "")
    _put(db, GEN_KEY, "0")


def _code(secret: str, step: int, gen: str) -> str:
    mac = hmac.new(bytes.fromhex(secret), f"{step}:{gen}".encode(), hashlib.sha256).digest()
    return f"{int.from_bytes(mac[:8], 'big') % 1_000_000:06d}"


def current_otp(db, now: float | None = None) -> tuple[str, int]:
    """(current code, seconds until it changes)."""
    secret = _get(db, SECRET_KEY)
    if not secret:
        return "", 0
    now = time.time() if now is None else now
    step = int(now) // OTP_PERIOD
    return _code(secret, step, _get(db, GEN_KEY)), OTP_PERIOD - int(now) % OTP_PERIOD


def otp_valid(db, code: str, now: float | None = None) -> bool:
    """True when the code is the current (or previous) one. Doesn't use it up."""
    secret = _get(db, SECRET_KEY)
    code = "".join(ch for ch in (code or "") if ch in ASCII_DIGITS)   # not isdigit(): "²" would pass
    if not secret or len(code) != 6:
        return False
    now = time.time() if now is None else now
    step = int(now) // OTP_PERIOD
    gen = _get(db, GEN_KEY)
    return any(hmac.compare_digest(_code(secret, st, gen), code) for st in (step, step - 1))


def check_and_consume_otp(db, code: str, now: float | None = None) -> bool:
    if not otp_valid(db, code, now):
        return False
    _put(db, GEN_KEY, str(int(_get(db, GEN_KEY) or "0") + 1))  # single use: the code changes right away
    return True


def public_url() -> str:
    return get_settings().public_url + DOWNLOAD_PATH
