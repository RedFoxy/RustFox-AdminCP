"""Update server for the recompiled RustDesk clients.

Public endpoints guarded only by the secret token in the URL. They always serve the published custom
release; metadata and files are looked up from database rows, never built from the request path."""
from __future__ import annotations

import hmac
import re
from html import escape
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import client_delivery, client_store
from .config import get_settings
from .db import get_db
from .models import ClientFile, ClientRelease

router = APIRouter(prefix="/updates/{token}")
_RELEASES = "/rustdesk/rustdesk/releases"


def _check_token(db: Session, token: str) -> None:
    if not hmac.compare_digest(token.encode(), client_store.update_token(db).encode()):
        raise HTTPException(404)


def _release(db: Session, release_id: str):
    rel = client_store.published(db, "custom")
    if rel is None or rel.release_id != release_id:
        raise HTTPException(404)
    return rel


@router.post("/api/version/latest")
def latest(token: str, db: Session = Depends(get_db)):
    # The JSON body (os, arch, device_id, ...) is not needed: everyone gets the published release.
    _check_token(db, token)
    rel = client_store.published(db, "custom")
    if client_store.update_url_problem():   # a PUBLIC_URL the client would reject: offer nothing
        rel = None
    url = f"{client_store.update_base_url(db)}{_RELEASES}/tag/{rel.release_id}" if rel else ""
    return {"url": url}


@router.get(_RELEASES + "/tag/{release_id}")
def tag_page(token: str, release_id: str, db: Session = Depends(get_db)):
    _check_token(db, token)
    rel = _release(db, release_id)
    items = "".join(
        f'<li><a href="../download/{quote(rel.release_id)}/{quote(f.file_name)}">{escape(f.file_name)}</a></li>'
        for f in rel.files)
    title = escape(f"RustDesk {rel.version}")
    return HTMLResponse(
        f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f'<meta name="robots" content="noindex"><title>{title}</title></head>'
        f'<body><h1>{title}</h1><ul>{items}</ul></body></html>')


@router.get(_RELEASES + "/download/{release_id}/{file_name}")
def download(request: Request, token: str, release_id: str, file_name: str, db: Session = Depends(get_db)) -> Response:
    _check_token(db, token)
    rel = _release(db, release_id)
    if file_name in (client_store.METADATA_NAME, client_store.SIG_NAME):
        path = client_store.release_dir(rel.kind, rel.release_id) / file_name
        as_attachment = False
    else:
        f = next((x for x in rel.files if x.file_name == file_name), None)
        if f is None:
            raise HTTPException(404)
        path = client_store.file_path(rel, f)
        as_attachment = True
    if not path.is_file():
        raise HTTPException(404)
    return client_delivery.send_file(request, path, file_name, as_attachment=as_attachment)


# Official clients hosted on the panel: any stored official release, published or not, so that
# already-distributed install scripts keep working after a newer version is published.
official_router = APIRouter()


@official_router.get("/clients/official/{version}/{file_name}")
def official_file(request: Request, version: str, file_name: str, db: Session = Depends(get_db)) -> Response:
    row = db.execute(
        select(ClientRelease, ClientFile).join(ClientFile, ClientFile.release_id == ClientRelease.id)
        .where(ClientRelease.kind == "official", ClientRelease.version == version,
               ClientFile.file_name == file_name)).first()
    if row is None:
        raise HTTPException(404)
    path = client_store.file_path(*row)
    if not path.is_file():
        raise HTTPException(404)
    return client_delivery.send_file(request, path, file_name)


# Public probe used by the delivery test: serves only files the test itself put in CLIENTS_DIR/.probe/.
probe_router = APIRouter()
_PROBE_NAME = re.compile(r"[0-9a-f]{1,64}\.bin")


@probe_router.get("/clients/probe/{name}")
def probe(request: Request, name: str, db: Session = Depends(get_db)) -> Response:
    under_test = client_delivery.probe_setting(db)
    if under_test is None or not _PROBE_NAME.fullmatch(name):
        raise HTTPException(404)
    path = Path(get_settings().clients_dir) / client_delivery.PROBE_DIR / name
    if not path.is_file():
        raise HTTPException(404)
    return client_delivery.send_file(request, path, name, delivery=under_test)
