from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


def utcnow() -> datetime:
    """Naive UTC datetime (SQLite does not store the time zone)."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def init_engine(url: str | None = None):
    global _engine, _SessionLocal
    url = url or get_settings().database_url
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
    _engine = create_engine(url, **kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(_engine, "connect")
        def _pragmas(dbapi_conn, _):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            if ":memory:" not in url:
                cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=15000")
            cur.close()

    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    from . import models  # noqa: F401  registers the tables
    Base.metadata.create_all(_engine)
    added = _add_missing_columns(_engine)
    with _engine.begin() as conn:
        _sync_indexes(conn)
        if ("users", "verification_exempt") in added:
            # users created before email confirmation existed keep signing in as before
            conn.execute(text("UPDATE users SET verification_exempt = 1"))
        if not conn.execute(text("SELECT 1 FROM settings WHERE key = :k"), {"k": CONN_MIGRATED}).first():
            # connection log values were stored in Italian before 2026.12.3: switch them to the English keys (once)
            for old, new in LEGACY_CONN_ACTIONS.items():
                conn.execute(text("UPDATE audit_conn SET action = :new WHERE action = :old"), {"new": new, "old": old})
            for old, new in LEGACY_CONN_AUTH.items():
                conn.execute(text("UPDATE audit_conn SET auth = replace(auth, :old, :new) WHERE auth LIKE :pat"),
                             {"new": new, "old": old, "pat": f"%{old}%"})
            conn.execute(text("INSERT INTO settings (key, value) VALUES (:k, '1')"), {"k": CONN_MIGRATED})
    return _engine


# indexes of earlier versions that no query uses any more
OBSOLETE_INDEXES = ("ix_login_attempts_ip_time", "ix_login_attempts_ip_key", "ix_audit_conn_nonce",
                    "ix_audit_file_nonce", "ix_audit_alarm_nonce")
CONN_MIGRATED = "migrated.conn_english"


def _sync_indexes(conn) -> None:
    """Existing databases: adds the indexes declared in the models and drops the obsolete ones."""
    for table in Base.metadata.sorted_tables:
        for index in table.indexes:
            index.create(conn, checkfirst=True)
    for name in OBSOLETE_INDEXES:
        conn.execute(text(f'DROP INDEX IF EXISTS "{name}"'))


LEGACY_CONN_ACTIONS = {"nuova": "new", "autorizzata": "authorized", "chiusa": "closed",
                       "rifiutata/annullata": "rejected/cancelled"}
LEGACY_CONN_AUTH = {"accettata": "accepted", "password temporanea": "temporary password",
                    "password permanente": "permanent password", "dispositivo fidato": "trusted device"}


def _add_missing_columns(engine) -> set[tuple[str, str]]:
    """Minimal migration: adds new columns to existing tables (SQLite)."""
    added: set[tuple[str, str]] = set()
    if engine.dialect.name != "sqlite":
        return added
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                ddl = col.type.compile(dialect=engine.dialect)
                default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
                if isinstance(default, bool):
                    default = int(default)
                clause = f" DEFAULT {default!r}" if isinstance(default, (int, str)) else ""
                conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{col.name}" {ddl}{clause}'))
                added.add((table.name, col.name))
    return added


def get_engine():
    if _engine is None:
        init_engine()
    return _engine


def SessionLocal() -> Session:
    if _SessionLocal is None:
        init_engine()
    return _SessionLocal()  # type: ignore[misc]


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
