from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import addressbook, bootstrap, ipguard, notify_send, security_log, validate
from . import account_public, admin_ab, admin_auth, admin_clients, admin_notify, admin_pages, admin_protect, admin_settings, api, public_download, settings_store, update_server
from .config import config_problems, get_settings
from .version import __version__
from .db import SessionLocal, get_engine, utcnow
from .security import prune
from .web import PASSWORD_CHANGE_PATH, AdminOnly, MustChangePassword, NeedLogin, bad_request_page

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

CSP = (
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; "
    "frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; "
    "img-src 'self' data:; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
    "object-src 'none'"
)


def _prune_once() -> None:
    db = SessionLocal()
    try:
        prune(db)
        notify_send.prune(db, utcnow())
        db.commit()
        ipguard.sweep()   # bans that ended leave memory
    except Exception:  # pragma: no cover
        logging.getLogger(__name__).exception("periodic cleanup failed")
        db.rollback()
    finally:
        db.close()


def _official_check_once() -> None:
    """Looks for a newer official RustDesk at most once every 24 hours; network errors are only logged."""
    from datetime import timedelta
    from . import official_mirror
    db = SessionLocal()
    try:
        last = settings_store.get_value(db, "clients.official_last_check")
        if last:
            try:
                if utcnow() - datetime.fromisoformat(last) < timedelta(hours=24):
                    return
            except ValueError:
                pass
        settings_store.put_value(db, "clients.official_last_check", utcnow().isoformat())
        db.commit()
        official_mirror.check_latest(db)
        db.commit()
    except Exception as exc:
        logging.getLogger(__name__).warning("check for a newer official RustDesk failed: %s", exc)
        db.rollback()
    finally:
        db.close()


def _admincp_check_once() -> None:
    """Looks for a newer RustFox AdminCP (the check itself runs at most once a day)."""
    from . import admincp_update
    db = SessionLocal()
    try:
        admincp_update.check(db)
    except Exception as exc:
        logging.getLogger(__name__).warning("check for a newer RustFox AdminCP failed: %s", exc)
        db.rollback()
    finally:
        db.close()


async def _prune_loop():
    while True:
        await asyncio.sleep(3600)
        await asyncio.to_thread(_prune_once)
        await asyncio.to_thread(_official_check_once)
        await asyncio.to_thread(_admincp_check_once)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logging.getLogger("rustfox").info("RustFox AdminCP %s", __version__)
    get_engine()
    db = SessionLocal()
    try:
        bootstrap.ensure_first_admin(db)
        ipguard.reload(db)   # bans, whitelist and blacklist, from before the restart
    finally:
        db.close()
    settings_store.maybe_reload(SessionLocal)
    security_log.prepare()   # fail2ban won't start a jail whose log file doesn't exist yet
    _prune_once()
    tasks = [asyncio.create_task(_prune_loop(), name="cleanup"),
             asyncio.create_task(notify_send.notify_loop(), name="notifications")]
    for task in tasks:
        task.add_done_callback(notify_send.log_if_crashed)
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def create_app() -> FastAPI:
    s = get_settings()
    problems = config_problems(s)
    if problems:
        msg = "Incomplete configuration in the .env file:\n  - " + "\n  - ".join(problems)
        logging.getLogger("rustfox.install").error(msg)
        raise SystemExit(msg)
    app = FastAPI(title="RustFox AdminCP", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[*s.allowed_hosts, "testserver"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        settings_store.maybe_reload(SessionLocal)  # settings changed in the panel or by reset-settings
        resp = await call_next(request)
        h = resp.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "same-origin")  # "no-referrer" makes browsers send Origin: null, which breaks the CSRF check
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if s.cookie_secure:  # HTTPS only from now on (against man-in-the-middle downgrades)
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        if request.url.path.startswith(("/admin", "/download", "/account", "/lang")):
            h["Content-Security-Policy"] = CSP
            h["Cache-Control"] = "no-store"
        return resp

    # added last, so it runs first: banned and blacklisted addresses are refused before anything else
    app.add_middleware(ipguard.Middleware)

    @app.exception_handler(NeedLogin)
    async def _need_login(request: Request, _exc: NeedLogin):
        if request.method == "GET":
            return RedirectResponse("/admin/login", status_code=303)
        return JSONResponse({"error": "sign-in required"}, status_code=401)

    @app.exception_handler(MustChangePassword)
    async def _must_change(request: Request, _exc: MustChangePassword):
        if request.method == "GET":
            return RedirectResponse(PASSWORD_CHANGE_PATH, status_code=303)
        return JSONResponse({"error": "change your password first"}, status_code=403)

    @app.exception_handler(AdminOnly)
    async def _admin_only(request: Request, _exc: AdminOnly):
        if request.method == "GET":
            return RedirectResponse("/admin/?m=forbidden", status_code=303)
        return JSONResponse({"error": "administrators only"}, status_code=403)

    @app.exception_handler(api._Unauthorized)
    async def _unauth(_request: Request, _exc):
        return JSONResponse({"error": "Invalid token"}, status_code=401)

    @app.exception_handler(RequestValidationError)
    async def _invalid_input(request: Request, exc: RequestValidationError):
        # the RustDesk clients and the update server keep FastAPI's own answer; pages get a 400 with words
        if request.url.path.startswith(("/api/", "/updates/")):
            return await request_validation_exception_handler(request, exc)
        return bad_request_page(request, validate.error_text(exc.errors()))

    @app.exception_handler(validate.Invalid)
    async def _invalid_value(request: Request, exc: validate.Invalid):
        return bad_request_page(request, exc)

    @app.exception_handler(addressbook.AbError)
    async def _ab_error(_request: Request, exc: addressbook.AbError):
        return api.err(exc, exc.status)   # address book API: {"error"} in the client's language

    @app.get("/favicon.ico", include_in_schema=False)
    def _favicon():
        return RedirectResponse("/static/logo.svg", status_code=301)

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(admin_auth.router)
    app.include_router(admin_pages.router)
    app.include_router(admin_ab.router)
    app.include_router(admin_clients.router)
    app.include_router(admin_settings.router)
    app.include_router(admin_notify.router)
    app.include_router(admin_protect.router)
    app.include_router(api.router)

    @app.get("/")
    def root():
        return RedirectResponse("/admin/", status_code=303)

    app.include_router(public_download.router)
    app.include_router(update_server.router)
    app.include_router(update_server.probe_router)
    app.include_router(update_server.official_router)
    app.include_router(account_public.router)
    app.include_router(account_public.misc_router)

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    return app


app = create_app()
