import base64
import hashlib
import json
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import client_store as cs
from app import events, official_mirror as om, update_signing
from app.config import get_settings
from app.models import AdminLog, ClientFile, ClientRelease
from conftest import admin_login, get_csrf, make_user

FIX = Path(__file__).parent / "fixtures"
BASE = "https://github.com/rustdesk/rustdesk/releases/download/{tag}/"


def _incoming():
    d = Path(get_settings().clients_dir) / ".incoming"
    return list(d.iterdir()) if d.exists() else []


def _sign(key: Ed25519PrivateKey, meta: bytes, key_id: str = update_signing.OFFICIAL_KEY_ID) -> bytes:
    sig = key.sign(update_signing.CONTEXT + meta)
    return json.dumps({"schema_version": 1, "algorithm": "ed25519", "key_id": key_id,
                       "signature": base64.b64encode(sig).decode()}).encode()


def _pub(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _meta(tag, files: dict[str, bytes], **over) -> bytes:
    arts = []
    for name, data in files.items():
        arts.append({"arch": "x86_64", "file_name": name, "format": name.rsplit(".", 1)[1], "platform": "windows",
                     "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                     "url": BASE.format(tag=tag) + name})
    d = {"app": "rustdesk", "package_id": "rustdesk", "release_id": tag, "schema_version": 1,
         "signature_key_id": update_signing.OFFICIAL_KEY_ID, "version": tag, "artifacts": arts}
    d.update(over)
    return json.dumps(d, sort_keys=True).encode()


def _github(tag, meta, sig, files, api_tag=None):
    """A fake GitHub: the releases API, the metadata, and the files."""
    base = BASE.format(tag=tag)
    routes = {om.RELEASES_API: json.dumps({"tag_name": api_tag or tag}).encode(),
              base + "rustdesk-update.json": meta, base + "rustdesk-update.json.sig": sig}
    routes.update({base + n: d for n, d in files.items()})

    def handler(req: httpx.Request) -> httpx.Response:
        body = routes.get(str(req.url))
        return httpx.Response(200, content=body) if body is not None else httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)


def test_rejects_bad_signature(db):
    meta = (FIX / "rustdesk-1.5.5-update.json").read_bytes().replace(b'"1.5.5"', b'"1.5.5"  ', 1)
    sig = (FIX / "rustdesk-1.5.5-update.json.sig").read_bytes()
    http = _github("1.5.5", meta, sig, {})
    seen = []
    orig = events.emit
    events.emit = lambda name, *a, **kw: seen.append(name)
    try:
        with pytest.raises(cs.StoreError):
            om.fetch_latest(db, "admin", http)
    finally:
        events.emit = orig
    assert "clients.official_failed" in seen
    assert db.query(ClientRelease).count() == 0
    assert not _incoming()


def test_rejects_hash_mismatch(db):
    meta = (FIX / "rustdesk-1.5.5-update.json").read_bytes()
    sig = (FIX / "rustdesk-1.5.5-update.json.sig").read_bytes()
    base = BASE.format(tag="1.5.5")
    files = {a["url"][len(base):]: b"not the real installer" for a in json.loads(meta)["artifacts"]}
    http = _github("1.5.5", meta, sig, files)
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", http)
    assert db.query(ClientRelease).count() == 0 and db.query(ClientFile).count() == 0
    assert not _incoming()


def test_rejects_wrong_hash_with_right_size(db, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(update_signing, "OFFICIAL_PUBLIC_KEY", _pub(key))
    files = {"rustdesk-1.5.5-x86_64.exe": b"MZ" + b"a" * 50, "rustdesk-1.5.5-x86_64.msi": b"ok" * 20}
    meta = json.loads(_meta("1.5.5", files))
    meta["artifacts"][1]["sha256"] = "0" * 64   # the second file is wrong
    meta = json.dumps(meta, sort_keys=True).encode()
    http = _github("1.5.5", meta, _sign(key, meta), files)
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", http)
    assert db.query(ClientRelease).count() == 0
    assert not (Path(get_settings().clients_dir) / "official" / "1.5.5").exists()
    assert not _incoming()


def test_rejects_file_bigger_than_declared(db, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(update_signing, "OFFICIAL_PUBLIC_KEY", _pub(key))
    small = {"rustdesk-1.5.5-x86_64.exe": b"MZ" + b"a" * 20}
    meta = _meta("1.5.5", small)
    http = _github("1.5.5", meta, _sign(key, meta), {"rustdesk-1.5.5-x86_64.exe": b"MZ" + b"a" * 5000})
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", http)
    assert db.query(ClientRelease).count() == 0 and not _incoming()


def test_rejects_tag_mismatch(db, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(update_signing, "OFFICIAL_PUBLIC_KEY", _pub(key))
    files = {"rustdesk-1.5.5-x86_64.exe": b"MZ1"}
    meta = _meta("1.5.5", files, version="1.5.4")
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", _github("1.5.5", meta, _sign(key, meta), files))
    assert db.query(ClientRelease).count() == 0


def test_network_error_is_a_store_error(db):
    def boom(req):
        raise httpx.ConnectError("no route")
    http = httpx.Client(transport=httpx.MockTransport(boom))
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", http)
    assert db.query(ClientRelease).count() == 0


def test_accepts_matching_artifacts(db, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(update_signing, "OFFICIAL_PUBLIC_KEY", _pub(key))
    files = {"rustdesk-1.5.5-x86_64.exe": b"MZ" + b"a" * 300, "rustdesk-1.5.5-x86_64.msi": b"\xd0\xcf" + b"b" * 200}
    meta = json.loads(_meta("1.5.5", files))
    # artifacts the panel doesn't know (or doesn't host) are skipped, not fatal
    meta["artifacts"].append({"arch": "riscv", "file_name": "x.exe", "format": "exe", "platform": "windows",
                              "sha256": "0" * 64, "size": 1, "url": BASE.format(tag="1.5.5") + "x.exe"})
    meta["artifacts"].append({"arch": "x86_64", "file_name": "evil.exe", "format": "exe", "platform": "windows",
                              "sha256": "0" * 64, "size": 1, "url": "https://evil.example/evil.exe"})
    meta = json.dumps(meta, sort_keys=True).encode()
    rel = om.fetch_latest(db, "admin", _github("1.5.5", meta, _sign(key, meta), files))
    assert (rel.kind, rel.version, rel.published) == ("official", "1.5.5", False)
    assert {f.file_name: f.sha256 for f in rel.files} == {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}
    for f in rel.files:
        assert cs.file_path(rel, f).read_bytes() == files[f.file_name]
        assert f.size == len(files[f.file_name]) and f.uploaded_by == "admin"
    assert cs.published(db, "official") is None
    assert not _incoming()
    with pytest.raises(cs.StoreError):   # a second fetch refuses before downloading anything
        om.fetch_latest(db, "admin", _github("1.5.5", meta, _sign(key, meta), files))
    assert db.query(ClientRelease).count() == 1 and len(db.query(ClientRelease).one().files) == 2


def _page_client(client, db):
    make_user(db)
    admin_login(client, db)
    return get_csrf(client.get("/admin/client").text)


def test_check_latest_sets_notice(client, db, monkeypatch):
    csrf = _page_client(client, db)
    f = cs.add_file(db, "official", "1.5.5", "windows", "x86_64", "exe", "a.exe", _tmp(b"MZ"), 2, "0" * 64, "a")
    cs.publish(db, f.release.id)
    assert "1.5.6" not in client.get("/admin/client").text
    http = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"tag_name": "1.5.6"})))
    seen = []
    monkeypatch.setattr(events, "emit", lambda name, *a, **kw: seen.append((name, kw)))
    assert om.check_latest(db, http) == "1.5.6"
    db.commit()
    assert "official-notice" in client.get("/admin/client").text
    assert om.check_latest(db, http) == "1.5.6"
    assert [n for n, _ in seen].count("clients.official_available") == 1


def test_no_notice_when_up_to_date(client, db):
    _page_client(client, db)
    f = cs.add_file(db, "official", "1.5.5", "windows", "x86_64", "exe", "a.exe", _tmp(b"MZ"), 2, "0" * 64, "a")
    cs.publish(db, f.release.id)
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"tag_name": "1.5.5"})))
    om.check_latest(db, http)
    db.commit()
    assert "official-notice" not in client.get("/admin/client").text


def _tmp(data: bytes) -> Path:
    d = Path(get_settings().clients_dir) / ".incoming"
    d.mkdir(parents=True, exist_ok=True)
    import secrets
    p = d / secrets.token_hex(8)
    p.write_bytes(data)
    return p


def test_fetch_route_audits_failure(client, db, monkeypatch):
    csrf = _page_client(client, db)

    def fail(db_, user, http=None):
        raise cs.StoreError("GitHub can't be reached right now.")
    monkeypatch.setattr(om, "fetch_latest", fail)
    r = client.post("/admin/client/official/fetch", data={"csrf": csrf})
    assert r.status_code == 400 and "GitHub can" in r.text
    assert any(a.action == "client_official_fetch" and "fail" in (a.detail or "") for a in db.query(AdminLog))


def test_fetch_route_ok(client, db, monkeypatch):
    csrf = _page_client(client, db)

    def ok(db_, user, http=None):
        f = cs.add_file(db_, "official", "1.5.5", "windows", "x86_64", "exe", "a.exe", _tmp(b"MZ"), 2, "0" * 64, user)
        return f.release
    monkeypatch.setattr(om, "fetch_latest", ok)
    r = client.post("/admin/client/official/fetch", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert any(a.action == "client_official_fetch" and "ok" in (a.detail or "") for a in db.query(AdminLog))


def test_second_fetch_while_one_runs_is_refused(db):
    assert om._FETCH_LOCK.acquire(blocking=False)
    try:
        with pytest.raises(cs.StoreError, match="already running"):
            om.fetch_latest(db, "admin", httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    finally:
        om._FETCH_LOCK.release()
    assert not om._FETCH_LOCK.locked() or om._FETCH_LOCK.acquire(blocking=False)


def test_lock_released_after_failure(db):
    def boom(req):
        raise httpx.ConnectError("no route")
    for _ in range(2):   # the second call must not hit "already running"
        with pytest.raises(cs.StoreError, match="GitHub can't be reached"):
            om.fetch_latest(db, "admin", httpx.Client(transport=httpx.MockTransport(boom)))


def test_failed_fetch_cleanup_does_not_emit_clients_deleted(db, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setattr(update_signing, "OFFICIAL_PUBLIC_KEY", _pub(key))
    files = {"rustdesk-1.5.5-x86_64.exe": b"MZ" + b"a" * 50, "rustdesk-1.5.5-x86_64.msi": b"ok" * 20}
    meta = _meta("1.5.5", files)
    http = _github("1.5.5", meta, _sign(key, meta), files)
    real, calls, seen = cs.add_file, [], []

    def flaky(*a, **kw):
        calls.append(1)
        if len(calls) == 2:
            raise cs.StoreError("boom")
        return real(*a, **kw)
    monkeypatch.setattr(cs, "add_file", flaky)
    monkeypatch.setattr(events, "emit", lambda name, *a, **kw: seen.append(name))
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", http)
    assert db.query(ClientRelease).count() == 0   # the partial release was removed...
    assert "clients.deleted" not in seen          # ...without telling anyone


def test_github_down_is_notified_once_per_failing_streak(db, monkeypatch):
    seen = []
    monkeypatch.setattr(events, "emit", lambda name, *a, **kw: seen.append((name, kw)))

    def boom(req):
        raise httpx.ConnectError("no route")
    down = httpx.Client(transport=httpx.MockTransport(boom))
    up = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"tag_name": "1.5.6"})))
    failed = lambda: [kw for n, kw in seen if n == "clients.official_failed"]
    for _ in range(3):   # the hourly check, then a manual download: one notice
        with pytest.raises(cs.StoreError):
            om.check_latest(db, down)
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", down)
    assert len(failed()) == 1 and failed()[0]["reason"] == "github_unreachable" and failed()[0]["detail"] == "ConnectError"
    om.check_latest(db, up)   # GitHub answers again: the streak is over
    with pytest.raises(cs.StoreError):
        om.check_latest(db, down)
    assert len(failed()) == 2


def _failures(monkeypatch):
    seen = []
    monkeypatch.setattr(events, "emit", lambda name, *a, **kw: seen.append((name, kw)))
    return lambda: [kw["reason"] for n, kw in seen if n == "clients.official_failed"]


def test_notice_re_arms_when_the_tag_list_answers_even_if_the_download_stops(db, monkeypatch):
    failed = _failures(monkeypatch)
    down = httpx.Client(transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    # the tag list answers, then the signature check fails: the download stops, but GitHub is reachable
    half = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"tag_name": "1.5.6"}) if str(r.url) == om.RELEASES_API
        else httpx.Response(200, content=b"junk")))
    with pytest.raises(cs.StoreError):
        om.check_latest(db, down)
    with pytest.raises(cs.StoreError):
        om.fetch_latest(db, "admin", half)   # stops at the signature, for a reason that isn't the network
    with pytest.raises(cs.StoreError):
        om.check_latest(db, down)
    assert failed().count("github_unreachable") == 2   # re-armed by the tag list answer


def test_unreachable_and_invalid_data_are_different_reasons(db, monkeypatch):
    failed = _failures(monkeypatch)
    down = httpx.Client(transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    junk = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"<html>oops")))
    wrong = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=["not", "an", "object"])))
    om.reset_net_state()
    with pytest.raises(cs.StoreError):
        om.check_latest(db, down)
    om.reset_net_state()
    with pytest.raises(cs.StoreError):
        om.check_latest(db, junk)
    om.reset_net_state()
    with pytest.raises(cs.StoreError):
        om.check_latest(db, wrong)
    assert failed() == ["github_unreachable", "github_invalid_data", "github_invalid_data"]


def test_an_odd_tag_is_notified_once(db, monkeypatch):
    failed = _failures(monkeypatch)
    odd = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"tag_name": "nightly"})))
    om.reset_net_state()
    for _ in range(3):
        with pytest.raises(cs.StoreError, match="doesn't recognise"):
            om.check_latest(db, odd)
    assert failed() == ["github_invalid_data"]


def test_downloads_failing_are_not_re_armed_by_a_working_api(db, monkeypatch):
    """The release list answers but the metadata download keeps failing: one notice, not one per try."""
    failed = _failures(monkeypatch)

    def handler(request):
        if "api.github.com" in str(request.url):
            return httpx.Response(200, json={"tag_name": "1.4.2"})
        raise httpx.ConnectError("download host down")
    half = httpx.Client(transport=httpx.MockTransport(handler))
    om.reset_net_state()
    for _ in range(3):
        with pytest.raises(cs.StoreError):
            om.fetch_latest(db, "admin", half)
    assert failed() == ["github_unreachable"]
