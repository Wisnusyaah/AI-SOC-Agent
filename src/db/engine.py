"""
Database engine for SamiGPT.

The URL comes from, in order:
  1. ``SAMIGPT_DATABASE_URL`` or ``DATABASE_URL`` in the process environment
     (what docker-compose sets for PostgreSQL)
  2. ``DATABASE_URL`` in a ``.env`` file in the working directory (local runs)
  3. ``database.url`` in config.json
  4. a local SQLite file at ``data/ai_controller/samigpt.db``

``postgresql://`` URLs are rewritten to use the psycopg 3 driver.
"""

from __future__ import annotations

import glob
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

import sqlalchemy as sa
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from ..core.logging import get_logger

logger = get_logger("sami.db")

DEFAULT_SQLITE_PATH = "data/ai_controller/samigpt.db"

_lock = threading.Lock()
_engine: Optional[Engine] = None
_engine_url: Optional[str] = None
_sessionmaker: Optional[sessionmaker] = None


def normalize_url(url: str) -> str:
    """Pick the psycopg 3 driver for PostgreSQL URLs (SQLAlchemy would default to psycopg2)."""
    url = url.strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _url_from_dotenv() -> Optional[str]:
    path = Path(".env")
    if not path.is_file():
        return None
    try:
        from dotenv import dotenv_values

        value = dotenv_values(path).get("DATABASE_URL")
    except Exception:
        return None
    return value if value and value.strip() else None


def database_url() -> str:
    for name in ("SAMIGPT_DATABASE_URL", "DATABASE_URL"):
        value = os.getenv(name)
        if value and value.strip():
            return normalize_url(value)
    from_dotenv = _url_from_dotenv()
    if from_dotenv:
        return normalize_url(from_dotenv)
    try:
        from ..core.config_storage import get_section

        configured = (get_section("database", {}) or {}).get("url")
    except Exception:  # config unreadable: fall back to the local file
        configured = None
    if configured and str(configured).strip():
        return normalize_url(str(configured))
    return f"sqlite:///{DEFAULT_SQLITE_PATH}"


def safe_url(url: str) -> str:
    """The URL with the password hidden, for logs and API responses."""
    try:
        return sa.engine.make_url(url).render_as_string(hide_password=True)
    except Exception:
        return "<unparseable database url>"


def _ensure_libpq_on_windows() -> None:
    """psycopg needs libpq.dll. On Windows, borrow the one from a PostgreSQL install if needed."""
    if os.name != "nt":
        return
    override = os.getenv("SAMIGPT_LIBPQ_DIR")
    candidates = [override] if override else sorted(
        glob.glob(r"C:\Program Files\PostgreSQL\*\bin"), reverse=True
    )
    for directory in candidates:
        if directory and (Path(directory) / "libpq.dll").is_file():
            if directory.lower() not in os.environ.get("PATH", "").lower():
                os.environ["PATH"] = directory + os.pathsep + os.environ.get("PATH", "")
                logger.info("Using libpq from %s", directory)
            return


def _create_engine(url: str) -> Engine:
    parsed = sa.engine.make_url(url)
    backend = parsed.get_backend_name()
    if backend == "sqlite":
        database = parsed.database
        in_memory = database in (None, "", ":memory:")
        kwargs = {}
        if in_memory:
            kwargs.update(connect_args={"check_same_thread": False}, poolclass=StaticPool)
        else:
            Path(database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        engine = sa.create_engine(url, **kwargs)

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record):
            # Take transaction control away from the driver (see _sqlite_begin below).
            dbapi_connection.isolation_level = None
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            if not in_memory:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=10000")
            cursor.close()

        @event.listens_for(engine, "begin")
        def _sqlite_begin(connection):
            # Take the write lock up front. With the default deferred transactions, two
            # threads that read and then write deadlock instead of waiting for each other.
            connection.exec_driver_sql("BEGIN IMMEDIATE")

        return engine
    if backend == "postgresql":
        _ensure_libpq_on_windows()
    return sa.create_engine(url, pool_pre_ping=True)


def get_engine(url: Optional[str] = None) -> Engine:
    """Return the process-wide engine, creating it on first use (or when ``url`` changes)."""
    global _engine, _engine_url, _sessionmaker
    wanted = normalize_url(url) if url else None
    with _lock:
        if _engine is not None and (wanted is None or wanted == _engine_url):
            return _engine
        if _engine is not None:
            _engine.dispose()
        target = wanted or database_url()
        _engine = _create_engine(target)
        _engine_url = target
        _sessionmaker = sessionmaker(bind=_engine, expire_on_commit=False)
        logger.info("Database engine ready: %s", safe_url(target))
        return _engine


def current_url() -> Optional[str]:
    return _engine_url


def reset_engine() -> None:
    """Dispose the engine (tests, or after the URL changed)."""
    global _engine, _engine_url, _sessionmaker
    with _lock:
        if _engine is not None:
            _engine.dispose()
        _engine = None
        _engine_url = None
        _sessionmaker = None


@contextmanager
def session_scope(engine: Optional[Engine] = None) -> Iterator[Session]:
    """A session that commits on success and rolls back on error."""
    if engine is not None:
        factory = sessionmaker(bind=engine, expire_on_commit=False)
    else:
        get_engine()
        factory = _sessionmaker
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
