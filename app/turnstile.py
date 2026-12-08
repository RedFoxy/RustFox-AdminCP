"""Server-side check of the Cloudflare Turnstile token. Fails closed."""
from __future__ import annotations

import logging

import httpx

from .config import get_settings
from .i18n import N_

log = logging.getLogger(__name__)

ACTION = "admin_login"
DOWNLOAD_ACTION = "download"
SETTINGS_ACTION = "settings"


async def verify(token: str, ip: str, action: str = ACTION, secret: str | None = None) -> bool:
    """secret: used to try new keys before activating them (Settings page)."""
    s = get_settings()
    if not token or len(token) > 2048:
        return False
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.post(
                s.turnstile_verify_url,
                data={"secret": secret or s.turnstile_secret_key, "response": token, "remoteip": ip},
            )
            data = r.json()
    except Exception as exc:  # network, JSON, etc.: deny
        log.warning("Turnstile unreachable: %s", exc)
        return False
    if not data.get("success"):
        log.info("Turnstile rejected: %s", data.get("error-codes"))
        return False
    if s.turnstile_is_test and secret is None:
        return True  # test keys don't return a real hostname/action
    if data.get("hostname") != s.public_host or data.get("action") != action:
        log.warning("Turnstile: unexpected hostname/action: %s %s", data.get("hostname"), data.get("action"))
        return False
    return True


async def secret_problem(secret: str) -> str | None:
    """Asks Cloudflare whether the Secret Key exists (with a fake token: it answers 'invalid-input-secret' if not)."""
    s = get_settings()
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.post(s.turnstile_verify_url, data={"secret": secret, "response": "rustfox-key-check"})
            codes = r.json().get("error-codes") or []
    except Exception as exc:
        log.warning("Turnstile unreachable: %s", exc)
        return N_("Can't reach Cloudflare right now: try again later.")
    if "invalid-input-secret" in codes or "missing-input-secret" in codes:
        return N_("Cloudflare doesn't recognise this Secret Key.")
    return None
