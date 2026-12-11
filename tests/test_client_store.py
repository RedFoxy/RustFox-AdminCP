import json
import os
import re
from pathlib import Path

import pytest

from app import client_store as cs
from app import update_signing as us
from app.config import get_settings


def _add(db, version, platform="windows", arch="x86_64", fmt="exe", name=None, kind="custom", content=b"MZdata"):
    tmp = Path(get_settings().clients_dir) / f"tmp-{os.urandom(4).hex()}"
    tmp.write_bytes(content)
    return cs.add_file(db, kind, version, platform, arch, fmt, name or f"rustdesk-{version}.exe",
                       tmp, len(content), "a" * 64, "admin")


def test_parse_official_names():
    assert cs.parse_name("rustdesk-1.5.5-x86_64.exe") == {
        "version": "1.5.5", "platform": "windows", "arch": "x86_64", "format": "exe"}
    assert cs.parse_name("rustdesk-1.5.5-aarch64.dmg") == {
        "version": "1.5.5", "platform": "macos", "arch": "aarch64", "format": "dmg"}
    assert cs.parse_name("rustdesk-1.5.5-x86-sciter.exe") == {
        "version": "1.5.5", "platform": "windows", "arch": "x86", "format": "exe"}
    assert cs.parse_name("mysupport.exe") == {
        "version": None, "platform": "windows", "arch": None, "format": "exe"}
    assert cs.parse_name("rustdesk-1.5.5+003-armv7.apk")["version"] == "1.5.5+003"
    assert cs.parse_name("rustdesk-1.5.5-universal.apk")["platform"] == "android"
    assert cs.parse_name("rustdesk-1.5.5-x86_64.AppImage")["format"] == "appimage"
    assert cs.parse_name("rustdesk-1.5.5-x86_64.deb")["platform"] == "linux"


def test_clean_name_rejects_paths():
    assert cs.clean_name("../../etc/x.exe") == "x.exe"
    assert cs.clean_name("a b.exe") == "ab.exe"
    assert cs.clean_name("C:\\dir\\y.exe") == "y.exe"
    for bad in ("..", ".hidden.exe", "   "):
        with pytest.raises(cs.StoreError):
            cs.clean_name(bad)


def test_custom_version_needs_build():
    with pytest.raises(cs.StoreError):
        cs.validate_version("custom", "1.5.5")
    assert cs.validate_version("custom", "1.5.5+003") == "1.5.5+003"
    assert cs.validate_version("official", "1.5.5") == "1.5.5"
    with pytest.raises(cs.StoreError):
        cs.validate_version("official", "1.5.5+003")


def test_next_custom_version(db):
    assert cs.next_custom_version(db, "1.5.5") == "1.5.5+001"
    _add(db, "1.5.5+001")
    _add(db, "1.5.5+002")
    assert cs.next_custom_version(db, "1.5.5") == "1.5.5+003"


def test_duplicate_file_rejected(db):
    first = _add(db, "1.5.5+001", content=b"MZfirst")
    path = cs.release_dir("custom", "v1.5.5+001") / first.file_name
    with pytest.raises(cs.StoreError):
        _add(db, "1.5.5+001", content=b"MZsecond")
    assert path.read_bytes() == b"MZfirst"
    assert len(db.query(cs.ClientFile).all()) == 1


def test_published_release_protected(db):
    f1 = _add(db, "1.5.5+001")
    r1 = f1.release
    cs.publish(db, r1.id)
    with pytest.raises(cs.StoreError):
        cs.delete_release(db, r1.id)
    with pytest.raises(cs.StoreError):
        cs.delete_file(db, f1.id)
    r2 = _add(db, "1.5.5+002").release
    cs.publish(db, r2.id)
    d = cs.release_dir("custom", "v1.5.5+001")
    assert d.exists()
    cs.delete_release(db, r1.id)
    assert not d.exists()
    assert cs.published(db, "custom").id == r2.id


def test_delete_file_removes_it_from_disk(db):
    f1 = _add(db, "1.5.5+001")
    f2 = _add(db, "1.5.5+001", platform="windows", arch="x86", name="b.exe")
    p = cs.release_dir("custom", "v1.5.5+001") / f2.file_name
    assert p.exists()
    cs.delete_file(db, f2.id)
    assert not p.exists()
    assert (cs.release_dir("custom", "v1.5.5+001") / f1.file_name).exists()


def test_metadata_written_and_signed(db):
    f = _add(db, "1.5.5+001")
    cs.publish(db, f.release.id)
    d = cs.release_dir("custom", "v1.5.5+001")
    raw = (d / "rustdesk-update.json").read_bytes()
    meta = json.loads(raw)
    assert meta["release_id"] == "v1.5.5+001" and meta["version"] == "1.5.5+001"
    assert meta["signature_key_id"] == "custom-update"
    assert meta["schema_version"] == 1 and meta["app"] == "rustdesk" and meta["package_id"] == "rustdesk"
    assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$", meta["published_at"])
    base = cs.update_base_url(db)
    art = meta["artifacts"][0]
    assert art["url"] == f"{base}/rustdesk/rustdesk/releases/download/v1.5.5+001/{f.file_name}"
    assert art["sha256"] == "a" * 64 and art["platform"] == "windows"
    sig = (d / "rustdesk-update.json.sig").read_bytes()
    assert us.verify_metadata(raw, sig, "custom-update", __import__("base64").b64decode(us.public_key_b64()))


def test_update_token_and_rotation(db):
    t = cs.update_token(db)
    assert len(t) >= 32 and cs.update_token(db) == t
    assert cs.update_base_url(db) == f"https://testserver/updates/{t}"
    f = _add(db, "1.5.5+001")
    cs.publish(db, f.release.id)
    d = cs.release_dir("custom", "v1.5.5+001")
    cs.rotate_update_token(db)
    t2 = cs.update_token(db)
    assert t2 != t
    assert t2 in json.loads((d / "rustdesk-update.json").read_bytes())["artifacts"][0]["url"]


def test_official_has_no_metadata(db):
    f = _add(db, "1.5.5", kind="official", name="rustdesk-1.5.5-x86_64.exe")
    cs.publish(db, f.release.id)
    assert not (cs.release_dir("official", "1.5.5") / "rustdesk-update.json").exists()


def test_sniff():
    assert cs.sniff_ok("exe", b"MZ..")
    assert not cs.sniff_ok("exe", b"PK..")
    assert cs.sniff_ok("msi", bytes.fromhex("D0CF11E0A1B11AE1"))
    assert cs.sniff_ok("apk", b"PK\x03\x04")
    assert cs.sniff_ok("deb", b"!<arch>\n")
    assert cs.sniff_ok("rpm", b"\xed\xab\xee\xdb")
    assert cs.sniff_ok("appimage", b"\x7fELF")
    assert cs.sniff_ok("dmg", b"anything")


def test_dmg_ok(tmp_path):
    good = tmp_path / "a.dmg"
    good.write_bytes(b"x" * 1000 + b"koly" + b"y" * 100)
    bad = tmp_path / "b.dmg"
    bad.write_bytes(b"x" * 2000)
    assert cs.dmg_ok(good) and not cs.dmg_ok(bad)


def test_reserved_names_rejected():
    import pytest
    for n in ("rustdesk-update.json", "RustDesk-Update.JSON", "rustdesk-update.json.sig",
              "rustdesk-update.json.tmp", "rustdesk-update.json.sig.tmp", "x/../Rustdesk-Update.json.SIG"):
        with pytest.raises(cs.StoreError):
            cs.clean_name(n)


def _hosted(db):
    exe = _add(db, "1.5.5", kind="official", name="rustdesk-1.5.5-x86_64.exe")
    _add(db, "1.5.5", platform="macos", arch="aarch64", fmt="dmg", kind="official", name="rustdesk-1.5.5.dmg")
    cs.publish(db, exe.release_id)
    cs.set_mode(db, "hosted")
    return exe


def test_hosted_mode_keeps_its_windows_exe(db):
    exe = _hosted(db)
    with pytest.raises(cs.StoreError, match="Switch the distribution mode first"):
        cs.delete_file(db, exe.id)
    assert cs.file_path(exe.release, exe).is_file()
    cs.set_mode(db, "official")
    cs.delete_file(db, exe.id)     # fine once the mode doesn't need it


def test_hosted_mode_refuses_official_release_without_exe(db):
    _hosted(db)
    other = _add(db, "1.5.6", platform="macos", arch="aarch64", fmt="dmg", kind="official", name="rustdesk-1.5.6.dmg")
    with pytest.raises(cs.StoreError, match="Switch the distribution mode first"):
        cs.publish(db, other.release_id)
    assert cs.published(db, "official").version == "1.5.5"
    good = _add(db, "1.5.7", kind="official", name="rustdesk-1.5.7-x86_64.exe")
    cs.publish(db, good.release_id)   # one with the exe is fine
    assert cs.published(db, "official").version == "1.5.7"
    cs.set_mode(db, "official")
    cs.publish(db, other.release_id)  # and outside hosted mode anything goes


def test_published_official_release_not_deletable_in_hosted_mode(db):
    exe = _hosted(db)
    with pytest.raises(cs.StoreError):
        cs.delete_release(db, exe.release_id)


def test_published_official_release_deletable_when_not_hosted(db):
    exe = _hosted(db)
    d = cs.release_dir("official", exe.release.release_id)
    with pytest.raises(cs.StoreError, match="hosted"):
        cs.delete_release(db, exe.release_id)
    cs.set_mode(db, "official")
    cs.delete_release(db, exe.release_id)
    assert cs.published(db, "official") is None
    assert not d.exists()
    with pytest.raises(cs.StoreError):
        cs.set_mode(db, "hosted")   # nothing left to host


def test_published_custom_release_still_protected_in_other_modes(db):
    f = _add(db, "1.5.5+001")
    cs.publish(db, f.release.id)
    assert cs.get_mode(db) == "official"
    with pytest.raises(cs.StoreError, match="update"):
        cs.delete_release(db, f.release.id)


def test_update_url_problem(monkeypatch):
    from dataclasses import replace
    for url, expect in (("https://x.example.com", ""), ("https://x.example.com:8443", "port"),
                        ("http://x.example.com", "https"), ("http://x.example.com:80", "port")):
        monkeypatch.setattr(cs, "get_settings", lambda u=url: replace(get_settings(), public_url=u))
        assert cs.update_url_problem() == expect
