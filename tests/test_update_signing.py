import base64
import json
import os
from pathlib import Path

from app.config import get_settings
from app.update_signing import (CUSTOM_KEY_ID, OFFICIAL_KEY_ID, OFFICIAL_PUBLIC_KEY, ensure_key,
                                public_key_b64, rotate_key, sign_metadata, verify_metadata)

FIX = Path(__file__).parent / "fixtures"


def test_official_release_signature_verifies():
    m = (FIX / "rustdesk-1.5.5-update.json").read_bytes()
    s = (FIX / "rustdesk-1.5.5-update.json.sig").read_bytes()
    assert verify_metadata(m, s, OFFICIAL_KEY_ID, OFFICIAL_PUBLIC_KEY)
    assert not verify_metadata(m + b" ", s, OFFICIAL_KEY_ID, OFFICIAL_PUBLIC_KEY)
    assert not verify_metadata(m, s, CUSTOM_KEY_ID, OFFICIAL_PUBLIC_KEY)   # different key_id


def test_own_key_signs_and_verifies(tmp_path):
    ensure_key()
    assert oct(os.stat(get_settings().update_key_file).st_mode & 0o777) == "0o600"
    pub = base64.b64decode(public_key_b64())
    assert len(pub) == 32
    sig = sign_metadata(b'{"a":1}')
    d = json.loads(sig)
    assert d == {"schema_version": 1, "algorithm": "ed25519", "key_id": "custom-update", "signature": d["signature"]}
    assert verify_metadata(b'{"a":1}', sig, CUSTOM_KEY_ID, pub)


def test_rotate_changes_public_key():
    ensure_key()
    old = public_key_b64()
    rotate_key()
    assert public_key_b64() != old
