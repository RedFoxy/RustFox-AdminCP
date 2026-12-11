"""ed25519 signing of the client update metadata (rustdesk-update.json).

The signature covers CONTEXT + the exact bytes of the metadata file. The private key is kept as
32 raw bytes in UPDATE_KEY_FILE (mode 0600) and is never shown or downloaded."""
from __future__ import annotations

import base64
import json
import os
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .config import get_settings

OFFICIAL_KEY_ID = "2026-ed25519-main"
OFFICIAL_PUBLIC_KEY = bytes.fromhex("34d62041bf86894b9d4a43dd96a176d7da23ec9c7f78859cc58d25162f6ab5b1")
CUSTOM_KEY_ID = "custom-update"
CONTEXT = b"RustDesk update metadata v1\n"

_lock = threading.Lock()


def _write_key(path: str, key: Ed25519PrivateKey) -> None:
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def ensure_key() -> None:
    """Creates the signing key if it doesn't exist yet."""
    path = get_settings().update_key_file
    with _lock:
        if not os.path.isfile(path):
            _write_key(path, Ed25519PrivateKey.generate())


def rotate_key() -> None:
    """Replaces the signing key with a new one."""
    with _lock:
        _write_key(get_settings().update_key_file, Ed25519PrivateKey.generate())


def _load() -> Ed25519PrivateKey:
    ensure_key()
    with open(get_settings().update_key_file, "rb") as f:
        return Ed25519PrivateKey.from_private_bytes(f.read())


def public_key_bytes() -> bytes:
    return _load().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_key_b64() -> str:
    return base64.b64encode(public_key_bytes()).decode("ascii")


def sign_metadata(metadata: bytes) -> bytes:
    """Returns the bytes of the .sig file for these exact metadata bytes."""
    signature = _load().sign(CONTEXT + metadata)
    return json.dumps({"schema_version": 1, "algorithm": "ed25519", "key_id": CUSTOM_KEY_ID,
                       "signature": base64.b64encode(signature).decode("ascii")}).encode("ascii")


def verify_metadata(metadata: bytes, sig: bytes, key_id: str, public_key: bytes) -> bool:
    try:
        d = json.loads(sig)
        if (not isinstance(d, dict) or d.get("schema_version") != 1 or d.get("algorithm") != "ed25519"
                or d.get("key_id") != key_id):
            return False
        Ed25519PublicKey.from_public_bytes(public_key).verify(base64.b64decode(d["signature"], validate=True),
                                                              CONTEXT + metadata)
        return True
    except (ValueError, KeyError, TypeError, InvalidSignature):
        return False
