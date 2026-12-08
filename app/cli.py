"""Emergency commands to run inside the container:

    docker compose exec api python -m app.cli create-admin <username>
    docker compose exec api python -m app.cli reset-password <username>
    docker compose exec api python -m app.cli reset-2fa <username>
    docker compose exec api python -m app.cli unlock <username>
    docker compose exec api python -m app.cli reset-settings   # back to the .env values
"""
from __future__ import annotations

import getpass
import secrets
import sys

from .db import SessionLocal, init_engine
from .models import AdminSession, ClientToken, User
from .security import hash_password, password_problem


def _ask_password(username: str) -> str:
    if not sys.stdin.isatty():
        pw = secrets.token_urlsafe(18)
        print(f"Generated password: {pw}")
        return pw
    while True:
        pw = getpass.getpass("New password (empty = generate one): ")
        if not pw:
            pw = secrets.token_urlsafe(18)
            print(f"Generated password: {pw}")
            return pw
        err = password_problem(pw, username)
        if err:
            print(err if isinstance(err, str) else str(err))
            continue
        if getpass.getpass("Repeat: ") == pw:
            return pw
        print("The passwords don't match.")


def main(argv: list[str]) -> int:
    if argv == ["reset-settings"]:
        from . import settings_store
        init_engine()
        db = SessionLocal()
        n = settings_store.reset_all(db)
        db.commit()
        print(f"Removed {n} panel settings: back to the .env values (within {settings_store.RELOAD_SECONDS} seconds).")
        return 0
    if len(argv) != 2 or argv[0] not in {"create-admin", "reset-password", "reset-2fa", "unlock"}:
        print(__doc__)
        return 2
    cmd, username = argv[0], argv[1].strip().lower()
    init_engine()
    db = SessionLocal()
    user = db.query(User).filter_by(username=username).one_or_none()
    if cmd == "create-admin":
        if user:
            print("That user already exists.")
            return 1
        db.add(User(username=username, password_hash=hash_password(_ask_password(username)), is_admin=True, must_change_password=True,
                    verification_exempt=True))
        db.commit()
        print(f"Administrator '{username}' created. You'll set up 2FA at the first sign-in.")
        return 0
    if not user:
        print("User not found.")
        return 1
    if cmd == "reset-password":
        user.password_hash = hash_password(_ask_password(username))
        user.must_change_password = True
        db.query(ClientToken).filter_by(user_id=user.id).update({"revoked": True})
    elif cmd == "reset-2fa":
        user.totp_secret, user.totp_enabled, user.totp_last_step = None, False, 0
    user.locked_until, user.failed_count = None, 0
    user.client_locked_until, user.client_failed_count = None, 0
    db.query(AdminSession).filter_by(user_id=user.id).delete()
    db.commit()
    print("Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
