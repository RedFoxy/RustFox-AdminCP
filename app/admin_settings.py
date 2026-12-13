"""Settings page (administrators only)."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from sqlalchemy.orm import Session

from . import events
from . import settings_store as st
from . import mailer, turnstile
from .i18n import Text
from .config import base_settings, get_settings
from .db import get_db
from .web import audit, check_csrf, client_ip, current_user, lang_of, redirect, render, require_admin, tr

router = APIRouter(prefix="/admin/settings", dependencies=[Depends(check_csrf), Depends(require_admin)])
SETTINGS_FIELDS = [f for f in st.FIELDS if f.group not in st.PROTECTION_GROUPS]   # the others: Protection page


def _page(request: Request, db: Session, error: str = "", status: int = 200, typed: dict | None = None,
          msg: str = ""):
    """typed: values from the form not saved yet (after a mail test), shown instead of the saved ones."""
    s, base = get_settings(), base_settings()
    typed = typed or {}
    groups: dict[str, list] = {}
    for f in SETTINGS_FIELDS:
        value = typed[f.name] if f.name in typed and f.kind != "secret" else getattr(s, f.name)
        groups.setdefault(f.group, []).append({
            "f": f, "value": value, "env": getattr(base, f.name), "source": st.source(f.name)})
    pending = st.pending_turnstile(db)
    return render(request, "settings.html", {
        "groups": groups, "error": error, "public_url": s.public_url, "mail_ok": s.mail_configured,
        "mail_transport": s.mail_transport, "gmail_token": mailer.gmail_token_present(),
        "ts_source": st.source("turnstile_secret_key"), "ts_test": s.turnstile_is_test,
        "ts_site_key": s.turnstile_site_key, "pending": pending,
        "pending_site_key": pending[0] if pending else "", "action": turnstile.SETTINGS_ACTION,
        "unsaved": bool(typed), "mail_group": st.G_MAIL, **({"msg": msg} if msg else {}),
    }, status)


def _form_values(form) -> tuple[dict[str, str], set[str]]:
    """The settings fields sent with the form, and the ones to put back to the .env value."""
    values = {f.name: str(form.get(f.name, "")) for f in SETTINGS_FIELDS if f.name in form}
    return values, {str(v) for v in form.getlist("reset")} & {f.name for f in SETTINGS_FIELDS}


@router.get("")
def settings_page(request: Request, db: Session = Depends(get_db)):
    return _page(request, db)


@router.post("")
async def settings_save(request: Request, db: Session = Depends(get_db)):
    values, reset = _form_values(await request.form())
    try:
        changed = st.save(db, values, reset)
    except ValueError as e:
        db.rollback()
        return _page(request, db, e, 400)
    if changed:
        audit(db, request, current_user(request), "settings_edit", ", ".join(changed))
        events.emit("settings.changed", db, fields=list(changed), by=current_user(request).username)   # names only, never values
    db.commit()
    st.load(db)
    return redirect("/admin/settings?m=saved")


@router.post("/mail-test")
async def mail_test(request: Request, db: Session = Depends(get_db)):
    """Sends a test email to the administrator using the values in the form, saved or not."""
    me = current_user(request)
    typed, reset = _form_values(await request.form())
    if not me.email:
        return _page(request, db, Text("Set an email address in your account first."), 400, typed)
    try:
        s = st.candidate(typed, reset)
    except ValueError as e:
        return _page(request, db, e, 400, typed)
    if not s.mail_configured:
        problem = (Text("Upload the Gmail token first.") if s.mail_transport == "gmail"
                   else Text("Fill in at least the sender and the SMTP server."))
        return _page(request, db, problem, 400, typed)
    try:
        await asyncio.to_thread(mailer.send, me.email, tr(request, "RustFox AdminCP: test email"),
                                tr(request, "If you can read this, outgoing email from RustFox AdminCP works.") + "\n",
                                lang_of(request), s)
    except mailer.MailError as e:
        return _page(request, db, Text("The test email wasn't sent: {reason}", reason=str(e)), 400, typed)
    audit(db, request, me, "settings_mail_test", me.email)
    db.commit()
    return _page(request, db, typed=typed, msg=Text("Test email sent to {email}: check your inbox. If everything "
                                                     "looks right, remember to save the settings.", email=me.email))


@router.post("/gmail-token")
async def gmail_token_upload(request: Request, token: UploadFile = File(...), db: Session = Depends(get_db)):
    raw = await token.read(mailer.MAX_TOKEN_FILE + 1)
    problem = mailer.gmail_token_problem(raw)
    if problem:
        return _page(request, db, problem, 400)
    mailer.save_gmail_token(raw)
    audit(db, request, current_user(request), "settings_gmail", "token uploaded")
    db.commit()
    return redirect("/admin/settings?m=gmail_ok#mail")


@router.post("/gmail-token/delete")
def gmail_token_delete(request: Request, db: Session = Depends(get_db)):
    mailer.remove_gmail_token()
    audit(db, request, current_user(request), "settings_gmail", "token removed")
    db.commit()
    return redirect("/admin/settings?m=gmail_removed#mail")


@router.post("/turnstile")
async def turnstile_new(request: Request, site_key: str = Form("", max_length=200),
                        secret_key: str = Form("", max_length=300), db: Session = Depends(get_db)):
    site_key, secret_key = site_key.strip(), secret_key.strip()
    problem = st.turnstile_key_problem(site_key, secret_key) or await turnstile.secret_problem(secret_key)
    if problem:
        return _page(request, db, problem, 400)
    st.set_pending_turnstile(db, site_key, secret_key)
    db.commit()
    return redirect("/admin/settings?m=ts_pending#turnstile")


@router.post("/turnstile/confirm")
async def turnstile_confirm(request: Request, cf_token: str = Form("", alias="cf-turnstile-response", max_length=4096),
                            db: Session = Depends(get_db)):
    pending = st.pending_turnstile(db)
    if not pending:
        return redirect("/admin/settings")
    if not await turnstile.verify(cf_token, client_ip(request), turnstile.SETTINGS_ACTION, secret=pending[1]):
        return _page(request, db, Text("The test with the new keys didn't pass: check that the Site Key and Secret "
                                       "Key belong to the same widget and that your domain is allowed in it."), 400)
    st.activate_pending_turnstile(db)
    audit(db, request, current_user(request), "settings_turnstile", "new keys activated")
    db.commit()
    st.load(db)
    return redirect("/admin/settings?m=ts_on#turnstile")


@router.post("/turnstile/cancel")
def turnstile_cancel(request: Request, db: Session = Depends(get_db)):
    st.clear_pending_turnstile(db)
    db.commit()
    return redirect("/admin/settings#turnstile")


@router.post("/turnstile/reset")
def turnstile_reset(request: Request, db: Session = Depends(get_db)):
    st.reset_turnstile(db)
    audit(db, request, current_user(request), "settings_turnstile", "back to the .env keys")
    db.commit()
    st.load(db)
    return redirect("/admin/settings?m=saved#turnstile")
