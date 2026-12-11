import base64
import os
import re
import zipfile
import io
from pathlib import Path
from urllib.parse import quote

import pytest

from app import client_config, client_store as cs
from app.config import get_settings

SHA = "ab" * 32


def _add(db, kind, version, name, platform="windows", arch="x86_64", fmt="exe", sha=SHA, publish=False):
    tmp = Path(get_settings().clients_dir) / f"tmp-{os.urandom(4).hex()}"
    tmp.write_bytes(b"MZ" + name.encode())
    cs.add_file(db, kind, version, platform, arch, fmt, name, tmp, tmp.stat().st_size, sha, "a")
    rel = db.query(cs.ClientRelease).filter_by(kind=kind, version=version).one()
    if publish:
        cs.publish(db, rel.id)
    return rel


def _decode_cmd(cmd: str) -> str:
    enc = re.search(r"-EncodedCommand (\S+)", cmd).group(1)
    return base64.b64decode(enc).decode("utf-16-le")


def _hosted_cmd(db) -> str:
    z = zipfile.ZipFile(io.BytesIO(client_config.installer_zip(db, mode="hosted")))
    return z.read(client_config.SCRIPT_NAME).decode()


def test_hosted_script_has_url_and_hash_and_no_github(db):
    _add(db, "official", "1.5.5", "rustdesk-1.5.5-x86_64.exe", publish=True)
    cmd = _hosted_cmd(db)
    ps = _decode_cmd(cmd)
    assert "https://testserver/clients/official/1.5.5/rustdesk-1.5.5-x86_64.exe" in ps
    assert SHA in ps
    assert "github.com" not in ps and "github.com" not in cmd
    assert "Get-FileHash" in ps and "Get-AuthenticodeSignature" in ps
    assert "__T_" not in ps and "__URL__" not in ps and "__SHA__" not in ps
    assert max(len(ln) for ln in cmd.splitlines()) < 8191


def test_official_zip_unchanged_by_default(db):
    ps = _decode_cmd(zipfile.ZipFile(io.BytesIO(client_config.installer_zip())).read(
        client_config.SCRIPT_NAME).decode())
    assert "api.github.com" in ps and "Get-FileHash" not in ps


def test_hosted_zip_without_file_raises(db):
    _add(db, "official", "1.5.5", "rustdesk-1.5.5-x86_64.deb", platform="linux", fmt="deb", publish=True)
    with pytest.raises(cs.StoreError):
        client_config.installer_zip(db, mode="hosted")


def test_official_route_serves_unpublished_too(client, db):
    _add(db, "official", "1.5.4", "rustdesk-1.5.4-x86_64.exe")
    _add(db, "official", "1.5.5", "rustdesk-1.5.5-x86_64.exe", publish=True)
    for v in ("1.5.4", "1.5.5"):
        r = client.get(f"/clients/official/{v}/rustdesk-{v}-x86_64.exe")
        assert r.status_code == 200 and r.content == b"MZ" + f"rustdesk-{v}-x86_64.exe".encode()
    assert client.get("/clients/official/1.5.5/nope.exe").status_code == 404
    assert client.get("/clients/official/9.9.9/rustdesk-1.5.5-x86_64.exe").status_code == 404
    assert client.get("/clients/official/..%2f1.5.5/rustdesk-1.5.5-x86_64.exe").status_code == 404
    assert client.get("/clients/official/1.5.5/..%2f..%2fx").status_code == 404
    assert client.get("/clients/official/1.5.5/%2e%2e").status_code == 404


def test_official_route_ignores_custom_releases(client, db):
    _add(db, "custom", "1.5.5+001", "rustdesk-1.5.5+001.exe", publish=True)
    assert client.get("/clients/official/1.5.5+001/rustdesk-1.5.5+001.exe").status_code == 404


def test_hosted_without_windows_file(db):
    _add(db, "official", "1.5.5", "rustdesk-1.5.5-x86_64.deb", platform="linux", fmt="deb", publish=True)
    with pytest.raises(cs.StoreError):
        cs.set_mode(db, "hosted")
    _add(db, "official", "1.5.5", "rustdesk-1.5.5-x86_64.exe")
    cs.set_mode(db, "hosted")
    assert cs.get_mode(db) == "hosted"
