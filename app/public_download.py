"""Public /scarica page: whoever has the OTP code shown in the admin panel downloads the installer."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from . import client_config, turnstile
from .config import get_settings
from .db import get_db
from .security import consteq, ip_blocked, new_token, record_attempt
from .web import audit, client_ip, render, same_origin

router = APIRouter()


def _page(request: Request, db: Session, error: str = "", status: int = 200):
    s = get_settings()
    pre = new_token()
    resp = render(request, "download.html", {
        "error": error, "pre": pre, "site_key": s.turnstile_site_key, "action": turnstile.DOWNLOAD_ACTION,
        "enabled": client_config.download_enabled(db),
    }, status=status)
    resp.set_cookie(s.pre_cookie, pre, max_age=900, path="/", secure=s.cookie_secure,
                    httponly=True, samesite="strict")
    resp.headers["X-Robots-Tag"] = "noindex"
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
    s = get_settings()
    ip = client_ip(request)
    if not same_origin(request) or not pre or not consteq(pre, request.cookies.get(s.pre_cookie, "")):
        return _page(request, db, "This page expired, please try again.", 400)
    if not client_config.download_enabled(db):
        return _page(request, db, status=404)
    if ip_blocked(db, ip):
        record_attempt(db, "download", "", ip, False, "ip_blocked")
        db.commit()
        return _page(request, db, "Too many failed attempts. Please try again later.", 429)
    if not await turnstile.verify(cf_token, ip, turnstile.DOWNLOAD_ACTION):
        record_attempt(db, "download", "", ip, False, "captcha")
        db.commit()
        return _page(request, db, "The anti-bot check didn't pass, please try again.", 400)
    if not client_config.check_and_consume_otp(db, code):
        record_attempt(db, "download", "", ip, False, "bad_code")
        db.commit()
        return _page(request, db, "Wrong or expired code: ask the person helping you for a new one.", 400)
    record_attempt(db, "download", "", ip, True, "download")
    audit(db, request, None, "public_download", request.headers.get("user-agent", "")[:200])
    db.commit()
    resp = Response(client_config.installer_zip(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{client_config.ZIP_NAME}"',
                             "Cache-Control": "no-store", "X-Robots-Tag": "noindex"})
    resp.delete_cookie(s.pre_cookie, path="/")
    return resp
