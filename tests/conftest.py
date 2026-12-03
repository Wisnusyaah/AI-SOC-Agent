"""Shared test setup.

Every test gets its own throwaway SQLite database. Without this, anything that touches the
detection store would follow DATABASE_URL from a developer's local .env and write to their
real PostgreSQL.
"""

import pytest


@pytest.fixture(autouse=True)
def _isolated_database(tmp_path, monkeypatch):
    from src.db.engine import reset_engine
    from src.db.migrate import forget_migrations
    from src.detections.store import reset_store
    from src.integrations.intel.service import reset_intel_service
    from src.triage.queue import reset_queue
    from src.triage.service import reset_service

    # Most tests read config.json back as plain JSON. The tests for the sealing itself turn this on.
    monkeypatch.setenv("SAMIGPT_SECRET_PROTECTION", "off")
    monkeypatch.setenv("SAMIGPT_USAGE_DIR", str(tmp_path / "usage"))  # never the real cost ledger
    monkeypatch.setenv("SAMIGPT_DATABASE_URL", f"sqlite:///{(tmp_path / 'samigpt-test.db').as_posix()}")
    reset_engine()
    forget_migrations()
    reset_store()
    reset_queue()
    reset_service()
    reset_intel_service()
    yield
    reset_engine()
    forget_migrations()
    reset_store()
    reset_queue()
    reset_service()
    reset_intel_service()
