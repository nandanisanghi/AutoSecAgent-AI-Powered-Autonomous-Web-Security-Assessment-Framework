"""Database engine, session factory and initialization."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import BACKEND_DIR, get_settings
from app.core.logging import get_logger

log = get_logger(__name__)


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionLocal: sessionmaker | None = None


def _sqlite_pragmas(dbapi_conn, _record):
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA busy_timeout=10000")
    cur.close()


def configure_engine(url: str | None = None) -> Engine:
    """(Re)configure the global engine. Used by the app and by tests."""
    global _engine, _SessionLocal
    url = url or get_settings().resolved_database_url
    kwargs: dict = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    if _engine is not None:
        _engine.dispose()
    _engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        event.listen(_engine, "connect", _sqlite_pragmas)
    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, autoflush=False)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        configure_engine()
    assert _engine is not None
    return _engine


def SessionLocal() -> Session:  # noqa: N802 - factory-style name
    if _SessionLocal is None:
        configure_engine()
    assert _SessionLocal is not None
    return _SessionLocal()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope: commit on success, rollback on error, always close."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_db() -> Iterator[Session]:
    """FastAPI dependency."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_database(use_migrations: bool = True) -> None:
    """Bring the schema to the latest version.

    Uses Alembic migrations (the source of truth). If Alembic is unavailable for
    some reason, falls back to ``create_all`` and logs it loudly.
    """
    import app.models  # noqa: F401 - register models

    engine = get_engine()
    if use_migrations:
        try:
            from alembic import command
            from alembic.config import Config

            cfg = Config(str(BACKEND_DIR / "alembic.ini"))
            cfg.set_main_option("script_location", str(Path(BACKEND_DIR / "migrations")))
            cfg.set_main_option("sqlalchemy.url", str(engine.url.render_as_string(hide_password=False)))
            cfg.attributes["configure_logger"] = False
            command.upgrade(cfg, "head")
            log.info("Database migrated to head")
            return
        except Exception:
            log.exception("Alembic migration failed; falling back to metadata.create_all")
    Base.metadata.create_all(engine)
