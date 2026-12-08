"""First start: if the database has no users, create the first administrator with a random password,
written ONCE in the container logs, which must be changed at the first sign-in.

Username and email come from FIRST_ADMIN_USERNAME / FIRST_ADMIN_EMAIL (asked by install.sh).
If the name is missing or too easy to guess, a random one is generated."""
from __future__ import annotations

import logging
import os
import re
import secrets

from sqlalchemy import func, select

from .mailer import normalize_email, valid_email
from .models import User
from .security import hash_password

log = logging.getLogger("rustfox.install")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
# names that intruders try first
GUESSABLE = {"admin", "administrator", "amministratore", "root", "rustdesk", "rustfox", "user", "utente",
             "test", "guest", "support", "supporto", "operator", "manager", "superuser", "sysadmin", "webmaster"}


def username_problem(name: str) -> str | None:
    if not USERNAME_RE.match(name):
        return "3-64 characters: lowercase letters, numbers, dot, dash, underscore"
    if name in GUESSABLE:
        return "too easy to guess"
    return None


def ensure_first_admin(db) -> str | None:
    """Returns the generated password, or None if there are already users."""
    if db.scalar(select(func.count()).select_from(User)):
        return None
    username = os.environ.get("FIRST_ADMIN_USERNAME", "").strip().lower()
    if username_problem(username):
        if username:
            log.warning("FIRST_ADMIN_USERNAME=%r not accepted (%s): using a random name",
                        username, username_problem(username))
        username = "adm-" + secrets.token_hex(4)
    email = normalize_email(os.environ.get("FIRST_ADMIN_EMAIL", ""))
    if email and not valid_email(email):
        log.warning("FIRST_ADMIN_EMAIL is not valid: ignored")
        email = ""
    password = secrets.token_urlsafe(15)  # 20 characters
    db.add(User(username=username, display_name="Administrator", email=email,
                password_hash=hash_password(password), is_admin=True, must_change_password=True,
                verification_exempt=True))
    db.commit()
    bar = "=" * 64
    log.warning("\n%s\n FIRST START: administrator created\n   username: %s\n   password: %s\n"
                " At the first sign-in you'll set up 2FA and choose a new password.\n"
                " If you lose this password: docker compose exec api python -m app.cli reset-password %s\n%s",
                bar, username, password, username, bar)
    return password
