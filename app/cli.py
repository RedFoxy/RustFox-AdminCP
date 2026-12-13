"""Emergency commands to run inside the container:

    docker compose exec api python -m app.cli create-admin <username>
    docker compose exec api python -m app.cli reset-password <username>
    docker compose exec api python -m app.cli reset-2fa <username>
    docker compose exec api python -m app.cli unlock <username>
    docker compose exec api python -m app.cli reset-settings   # back to the .env values
    docker compose exec api python -m app.cli unban <ip|network|all>   # then restart the container
"""
from __future__ import annotations

import getpass
import secrets
import sys

from . import accounts
from .db import SessionLocal, init_engine
from .models import AdminSession, User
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
            print(err)
            continue
        if getpass.getpass("Repeat: ") == pw:
            return pw
        print("The passwords don't match.")


def _unban(target: str) -> int:
    """Closes the active bans of an address or network (or all of them) and removes the blacklist entries
    that contain it. The running panel keeps its copy in memory until it restarts."""
    from . import ipguard
    from .db import utcnow
    from .models import IpBan, IpListEntry
    every = target.strip().lower() == "all"
    net = None if every else ipguard.parse_network(target)
    if not every and net is None:
        print("Give an IP address, a network (like 192.168.0.0/16) or all.")
        return 2

    def hits(text: str) -> bool:
        other = ipguard.parse_network(text)
        return every or (other is not None and other.version == net.version and other.overlaps(net))
    init_engine()
    db = SessionLocal()
    now = utcnow()
    bans = [b for b in db.query(IpBan).filter(IpBan.closed_at.is_(None), IpBan.until > now) if hits(b.network)]
    for b in bans:
        b.closed_at = now
        print(f"Ban lifted: {b.network} (until {b.until:%Y-%m-%d %H:%M} UTC)")
    entries = [e for e in db.query(IpListEntry).filter_by(kind="deny") if hits(e.network)]
    for e in entries:
        db.delete(e)
        print(f"Removed from the blacklist: {e.network}")
    db.commit()
    if not bans and not entries:
        print("Nothing to do: no active ban or blacklist entry matches.")
        return 0
    print("Restart the panel for it to take effect: docker compose restart api")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["reset-settings"]:
        from . import settings_store
        init_engine()
        db = SessionLocal()
        n = settings_store.reset_all(db)
        db.commit()
        print(f"Removed {n} panel settings: back to the .env values (within {settings_store.RELOAD_SECONDS} seconds).")
        return 0
    if len(argv) == 2 and argv[0] == "unban":
        return _unban(argv[1])
    if len(argv) != 2 or argv[0] not in {"create-admin", "reset-password", "reset-2fa", "unlock"}:
        print(__doc__)
        return 2
    cmd, username = argv[0], argv[1].strip().lower()
    init_engine()
    db = SessionLocal()
    user = db.query(User).filter_by(username=username).one_or_none()
    if cmd == "create-admin":
        err = accounts.username_problem(db, username, admin=True)
        if err:
            print(err)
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
        accounts.set_password(db, user, _ask_password(username))
        user.must_change_password = True
    elif cmd == "reset-2fa":
        user.totp_secret, user.totp_enabled, user.totp_last_step = None, False, 0
    accounts.unlock(user)
    db.query(AdminSession).filter_by(user_id=user.id).delete()
    db.commit()
    print("Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
