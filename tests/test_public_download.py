import hashlib
import io
import os
import re
import zipfile
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app import client_config, client_store as cs, public_download as pd
from app.config import get_settings
from app.db import utcnow
from app.main import app
from app.models import DownloadGrant

WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
LINUX = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
ANDROID = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"


def _add(db, name, platform, arch, fmt, content, kind="custom", version="1.5.5+001"):
    tmp = Path(get_settings().clients_dir) / f"tmp-{os.urandom(4).hex()}"
    tmp.write_bytes(content)
    return cs.add_file(db, kind, version, platform, arch, fmt, name, tmp, len(content),
                       hashlib.sha256(content).hexdigest(), "admin")


def _custom(db):
    exe = _add(db, "rustdesk-1.5.5-x86_64.exe", "windows", "x86_64", "exe", b"MZ" + b"w" * 100)
    _add(db, "rustdesk-1.5.5-aarch64.dmg", "macos", "aarch64", "dmg", b"dmgdata")
    _add(db, "rustdesk-1.5.5.apk", "android", "universal", "apk", b"PK\x03\x04apk")
    cs.publish(db, exe.release_id)
    cs.set_mode(db, "custom")
    return exe


def _submit(db, ua):
    client_config.set_download_enabled(db, True)
    db.commit()
    code = client_config.current_otp(db)[0]
    anon = TestClient(app, headers={"Origin": "http://testserver", "User-Agent": ua})
    pre = re.search(r'name="pre" value="([^"]+)"', anon.get("/download").text).group(1)
    r = anon.post("/download", data={"code": code, "pre": pre, "cf-turnstile-response": "ok"})
    return anon, r, code


def _links(html):
    return re.findall(r'href="(/download/file/[^"]+)"', html)


def test_detect_os():
    assert pd.detect_os(WIN) == "windows"
    assert pd.detect_os(MAC) == "macos"
    assert pd.detect_os(LINUX) == "linux"
    assert pd.detect_os(ANDROID) == "android"
    assert pd.detect_os(IPHONE) is None
    assert pd.detect_os("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)") is None
    assert pd.detect_os("") is None


def test_code_gives_page_with_buttons_custom(db):
    _custom(db)
    anon, r, code = _submit(db, WIN)
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert "no-store" in r.headers["cache-control"] and r.headers["x-robots-tag"] == "noindex"
    links = _links(r.text)
    assert len(links) == 3
    auto = re.search(r'data-auto="([^"]+)"', r.text).group(1)
    assert auto in links
    assert "15 minutes" in r.text
    f = anon.get(auto)
    assert f.status_code == 200 and "rustdesk-1.5.5-x86_64.exe" in f.headers["content-disposition"]
    assert not client_config.check_and_consume_otp(db, code)   # consumed


def test_iphone_gets_buttons_only(db):
    _custom(db)
    anon, r, _ = _submit(db, IPHONE)
    assert r.status_code == 200 and len(_links(r.text)) == 3 and "data-auto" not in r.text


def test_buttons_work_within_15_minutes_then_expire(db, monkeypatch):
    _custom(db)
    anon, r, _ = _submit(db, MAC)
    link = _links(r.text)[0]
    assert anon.get(link).status_code == 200
    assert db.query(DownloadGrant).count() == 1
    assert "token" not in DownloadGrant.__table__.columns
    token = link.split("/")[3]
    assert db.query(DownloadGrant).one().token_hash == hashlib.sha256(token.encode()).hexdigest()
    now = utcnow()
    monkeypatch.setattr(pd, "utcnow", lambda: now + timedelta(minutes=16))
    gone = anon.get(link)
    assert gone.status_code == 410 and "new code" in gone.text
    assert anon.get("/download/file/nonsense/script").status_code == 410
    from app import security
    from app.security import prune
    monkeypatch.setattr(security, "utcnow", lambda: now + timedelta(minutes=16))
    prune(db)
    db.commit()
    assert db.query(DownloadGrant).count() == 0


def test_windows_custom_comes_zipped(db):
    exe = _custom(db)
    anon, r, _ = _submit(db, WIN)
    z = zipfile.ZipFile(io.BytesIO(anon.get(re.search(r'data-auto="([^"]+)"', r.text).group(1)).content))
    assert z.namelist() == ["rustdesk-1.5.5-x86_64.exe"]
    assert hashlib.sha256(z.read("rustdesk-1.5.5-x86_64.exe")).hexdigest() == exe.sha256
    rel = exe.release
    cached = cs.release_dir(rel.kind, rel.release_id) / ".zip" / "rustdesk-1.5.5-x86_64.exe.zip"
    assert cached.is_file()
    # the dmg is delivered as it is
    mac = next(l for l in _links(r.text) if anon.get(l).headers["content-disposition"].count(".dmg"))
    assert anon.get(mac).content == b"dmgdata"


def test_cached_zip_removed_with_file(db):
    exe = _custom(db)
    rel = exe.release
    anon, r, _ = _submit(db, WIN)
    anon.get(re.search(r'data-auto="([^"]+)"', r.text).group(1))
    cached = cs.release_dir(rel.kind, rel.release_id) / ".zip" / "rustdesk-1.5.5-x86_64.exe.zip"
    assert cached.is_file()
    cs.delete_file(db, exe.id)
    assert not cached.exists()


def test_official_mode_unchanged_for_windows(db):
    anon, r, _ = _submit(db, WIN)
    auto = re.search(r'data-auto="([^"]+)"', r.text).group(1)
    f = anon.get(auto)
    assert f.headers["content-type"] == "application/zip"
    assert sorted(zipfile.ZipFile(io.BytesIO(f.content)).namelist()) == ["README.txt", "install-rustdesk.cmd"]
    anon, r, _ = _submit(db, MAC)
    assert "https://github.com/rustdesk/rustdesk/releases/latest" in r.text
    assert client_config.encode(client_config.server_config()) in r.text
    assert "data-auto" not in r.text


def test_hosted_mode_non_windows_gets_official_file(db):
    _add(db, "rustdesk-1.5.5-x86_64.exe", "windows", "x86_64", "exe", b"MZofficial", kind="official", version="1.5.5")
    dmg = _add(db, "rustdesk-1.5.5-aarch64.dmg", "macos", "aarch64", "dmg", b"dmgoff", kind="official", version="1.5.5")
    cs.publish(db, dmg.release_id)
    cs.set_mode(db, "hosted")
    anon, r, _ = _submit(db, MAC)
    auto = re.search(r'data-auto="([^"]+)"', r.text).group(1)
    assert anon.get(auto).content == b"dmgoff"
    assert client_config.encode(client_config.server_config()) in r.text
    anon, r, _ = _submit(db, WIN)
    auto = re.search(r'data-auto="([^"]+)"', r.text).group(1)
    assert anon.get(auto).headers["content-type"] == "application/zip"


def test_mode_without_files_shows_message(db):
    exe = _custom(db)
    anon, r, _ = _submit(db, WIN)
    link = _links(r.text)[0]
    import shutil
    shutil.rmtree(cs.release_dir("custom", exe.release.release_id))
    db.query(type(exe)).delete()
    from app.models import ClientRelease
    db.query(ClientRelease).delete()
    db.commit()
    assert anon.get(link).status_code == 404       # offer no longer exists
    anon, r, _ = _submit(db, WIN)
    assert r.status_code == 200 and "nothing to download" in r.text and not _links(r.text)


def test_unknown_offer_is_404(db):
    _custom(db)
    anon, r, _ = _submit(db, WIN)
    token = _links(r.text)[0].split("/")[3]
    assert anon.get(f"/download/file/{token}/f99999").status_code == 404
    assert anon.get(f"/download/file/{token}/..%2f..%2fetc").status_code == 404


def test_wrong_code_still_rejected(db):
    client_config.set_download_enabled(db, True)
    db.commit()
    anon = TestClient(app, headers={"Origin": "http://testserver", "User-Agent": WIN})
    pre = re.search(r'name="pre" value="([^"]+)"', anon.get("/download").text).group(1)
    r = anon.post("/download", data={"code": "000000", "pre": pre, "cf-turnstile-response": "ok"})
    assert r.status_code == 400 and db.query(DownloadGrant).count() == 0


def test_admin_zip_follows_custom_mode(client, db):
    from conftest import admin_login, make_user
    _custom(db)
    make_user(db)
    admin_login(client, db)
    r = client.get("/admin/client/install-rustdesk.zip")
    assert r.status_code == 200
    assert zipfile.ZipFile(io.BytesIO(r.content)).namelist() == ["rustdesk-1.5.5-x86_64.exe"]


def _android_default(db, archs):
    for a in archs:
        _add(db, f"rustdesk-1.5.5-{a}.apk", "android", a, "apk", b"PK\x03\x04" + a.encode(), kind="official", version="1.5.5")
    rel = db.query(__import__("app.models", fromlist=["ClientRelease"]).ClientRelease).one()
    exe = _add(db, "rustdesk-1.5.5-x86_64.exe", "windows", "x86_64", "exe", b"MZo", kind="official", version="1.5.5")
    cs.publish(db, rel.id)
    cs.set_mode(db, "hosted")
    offs = pd.offers(db, "hosted")
    return next(o for o in offs if o["platform"] == "android" and o["default"])


def test_android_default_prefers_universal(db):
    d = _android_default(db, ["aarch64", "x86_64", "universal"])
    from app.models import ClientFile
    assert db.get(ClientFile, d["file_id"]).arch == "universal"


def test_android_default_prefers_aarch64_over_x86_64(db):
    d = _android_default(db, ["x86_64", "aarch64"])
    from app.models import ClientFile
    assert db.get(ClientFile, d["file_id"]).arch == "aarch64"


def test_code_not_consumed_when_nothing_to_offer(db):
    cs.set_mode(db, "official")
    from app.models import ClientRelease
    exe = _custom(db)
    import shutil
    shutil.rmtree(cs.release_dir("custom", exe.release.release_id))
    db.query(type(exe)).delete()
    db.query(ClientRelease).delete()
    db.commit()
    anon, r, code = _submit(db, WIN)
    assert "nothing to download" in r.text and db.query(DownloadGrant).count() == 0
    assert client_config.otp_valid(db, code)                 # still usable
    assert client_config.check_and_consume_otp(db, code)


def test_file_links_stop_when_download_is_turned_off(db):
    _custom(db)
    anon, r, _ = _submit(db, WIN)
    link = _links(r.text)[0]
    client_config.set_download_enabled(db, False)
    db.commit()
    assert anon.get(link).status_code == 410


def test_admin_zip_custom_without_windows_exe(client, db):
    from conftest import admin_login, make_user
    dmg = _add(db, "rustdesk-1.5.5-aarch64.dmg", "macos", "aarch64", "dmg", b"dmgdata")
    cs.publish(db, dmg.release_id)
    cs.set_mode(db, "custom")
    make_user(db)
    admin_login(client, db)
    r = client.get("/admin/client/install-rustdesk.zip", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("m=client_no_windows")
    _add(db, "rustdesk-1.5.5.msi", "windows", "x86_64", "msi", b"\xd0\xcf\x11\xe0" + b"m" * 50)
    r = client.get("/admin/client/install-rustdesk.zip")
    assert zipfile.ZipFile(io.BytesIO(r.content)).namelist() == ["rustdesk-1.5.5.msi"]
