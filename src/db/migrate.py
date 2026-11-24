"""Run Alembic migrations from code, so the app creates and upgrades its own tables on start."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Optional

from alembic import command
from alembic.config import Config
from sqlalchemy.engine import Engine

from ..core.logging import get_logger
from .engine import get_engine, safe_url

logger = get_logger("sami.db.migrate")

_MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_lock = threading.Lock()
_migrated: set = set()


def _config(connection) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(_MIGRATIONS_DIR))
    cfg.attributes["connection"] = connection
    return cfg


def upgrade(engine: Optional[Engine] = None, revision: str = "head") -> None:
    """Bring the schema up to ``revision`` (default: latest)."""
    engine = engine or get_engine()
    with engine.begin() as connection:
        command.upgrade(_config(connection), revision)


def ensure_schema(engine: Optional[Engine] = None) -> Engine:
    """Migrate once per engine URL per process and return the engine."""
    engine = engine or get_engine()
    key = engine.url.render_as_string(hide_password=False)
    with _lock:
        if key not in _migrated:
            upgrade(engine)
            _migrated.add(key)
            logger.info("Database schema is up to date (%s)", safe_url(key))
    return engine


def forget_migrations() -> None:
    """Tests: drop the 'already migrated' memory."""
    with _lock:
        _migrated.clear()
