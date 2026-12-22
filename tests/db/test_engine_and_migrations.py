"""Database URL resolution and the Alembic migrations."""


import json

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from src.db import engine as db_engine
from src.db import migrate
from src.db.models import Base


# -- URL handling -------------------------------------------------------------
@pytest.mark.parametrize(
    "given, expected",
    [
        ("postgresql://u:p@h:5432/d", "postgresql+psycopg://u:p@h:5432/d"),
        ("postgres://u:p@h/d", "postgresql+psycopg://u:p@h/d"),
        ("postgresql+psycopg://u:p@h/d", "postgresql+psycopg://u:p@h/d"),
        ("sqlite:///x.db", "sqlite:///x.db"),
        ("  postgresql://u:p@h/d \n", "postgresql+psycopg://u:p@h/d"),
    ],
)
def test_normalize_url_selects_the_psycopg_3_driver(given, expected):
    assert db_engine.normalize_url(given) == expected


def test_safe_url_hides_the_password():
    shown = db_engine.safe_url("postgresql+psycopg://samigpt:s3cret-pass@localhost:5432/samigpt")
    assert "s3cret-pass" not in shown and "samigpt" in shown and "localhost:5432" in shown


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    for name in ("SAMIGPT_DATABASE_URL", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)  # no .env here
    monkeypatch.setattr("src.core.config_storage.get_section", lambda *a, **k: {})
    return tmp_path


def test_the_default_is_a_local_sqlite_file(clean_env):
    assert db_engine.database_url() == "sqlite:///data/ai_controller/samigpt.db"


def test_the_environment_beats_everything_else(clean_env, monkeypatch):
    (clean_env / ".env").write_text("DATABASE_URL=postgresql://dotenv:pw@h/db\n")
    monkeypatch.setenv("DATABASE_URL", "postgresql://generic:pw@h/db")
    assert db_engine.database_url() == "postgresql+psycopg://generic:pw@h/db"
    monkeypatch.setenv("SAMIGPT_DATABASE_URL", "sqlite:///explicit.db")
    assert db_engine.database_url() == "sqlite:///explicit.db"


def test_a_local_dotenv_file_supplies_database_url(clean_env):
    (clean_env / ".env").write_text("POSTGRES_PASSWORD=x\nDATABASE_URL=postgresql://samigpt:pw@localhost:5432/samigpt\n")
    assert db_engine.database_url() == "postgresql+psycopg://samigpt:pw@localhost:5432/samigpt"


def test_config_json_is_the_last_resort_before_the_default(clean_env, monkeypatch):
    monkeypatch.setattr("src.core.config_storage.get_section", lambda *a, **k: {"url": "postgresql://cfg:pw@h/db"})
    assert db_engine.database_url() == "postgresql+psycopg://cfg:pw@h/db"
    (clean_env / ".env").write_text("DATABASE_URL=sqlite:///from-dotenv.db\n")
    assert db_engine.database_url() == "sqlite:///from-dotenv.db"


def test_the_legacy_settings_env_file_is_not_the_compose_dotenv():
    """`.env` holds DATABASE_URL and compose settings. The old settings-file source must not read it."""
    from src.core import config_storage

    assert config_storage.ENV_FILE != ".env"


def test_a_compose_style_dotenv_does_not_hide_config_json(tmp_path, monkeypatch):
    """Regression: a root .env used to take priority over config.json and drop the Falcon settings."""
    import json

    from src.core.config_storage import load_config_from_file

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("POSTGRES_PASSWORD=x\nDATABASE_URL=postgresql://u:p@h/d\n")
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "edr": {
            "edr_type": "falcon",
            "base_url": "https://api.crowdstrike.com",
            "api_key": "real-id",
            "additional_params": {"client_secret": "real-secret"},
        }
    }))
    config = load_config_from_file(config_path=str(config_path))
    assert config.edr is not None and config.edr.api_key == "real-id"


# -- engine ----------------------------------------------------------------
def test_the_sqlite_engine_enforces_foreign_keys_and_creates_its_folder(tmp_path):
    target = tmp_path / "nested" / "dir" / "db.sqlite"
    engine = db_engine._create_engine(f"sqlite:///{target.as_posix()}")
    with engine.begin() as conn:
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert conn.exec_driver_sql("PRAGMA journal_mode").scalar().lower() == "wal"
    assert target.parent.is_dir()
    engine.dispose()


def test_get_engine_is_shared_and_follows_a_new_url(tmp_path):
    first = db_engine.get_engine(f"sqlite:///{(tmp_path / 'a.db').as_posix()}")
    assert db_engine.get_engine() is first
    second = db_engine.get_engine(f"sqlite:///{(tmp_path / 'b.db').as_posix()}")
    assert second is not first and db_engine.get_engine() is second


def test_session_scope_commits_and_rolls_back(tmp_path):
    engine = db_engine._create_engine(f"sqlite:///{(tmp_path / 's.db').as_posix()}")
    with engine.begin() as conn:
        conn.exec_driver_sql("create table t (x integer)")
    with db_engine.session_scope(engine) as session:
        session.execute(sa.text("insert into t values (1)"))
    with pytest.raises(RuntimeError):
        with db_engine.session_scope(engine) as session:
            session.execute(sa.text("insert into t values (2)"))
            raise RuntimeError("boom")
    with engine.connect() as conn:
        assert conn.exec_driver_sql("select x from t").scalars().all() == [1]
    engine.dispose()


# -- migrations --------------------------------------------------------------
@pytest.fixture
def engine(tmp_path):
    engine = db_engine._create_engine(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")
    yield engine
    engine.dispose()


def test_upgrade_creates_the_tables_and_is_repeatable(engine):
    migrate.upgrade(engine)
    migrate.upgrade(engine)  # nothing to do the second time
    inspector = sa.inspect(engine)
    assert set(inspector.get_table_names()) == {
        "alembic_version", "detections", "jobs", "findings", "recommendations", "intel_lookups",
        "cti_lookups", "incident_reports",
        "worker_heartbeats", "tool_permission_audits", "worker_controls",
    }
    indexes = {index["name"] for index in inspector.get_indexes("detections")}
    assert {"ix_detections_endpoint_id", "ix_detections_state_rank", "ix_detections_dedupe"} <= indexes
    with engine.connect() as conn:
        assert conn.exec_driver_sql("select version_num from alembic_version").scalar() == "0015_finding_context"


def test_the_migration_matches_the_models(engine):
    """If this fails, a model changed without a new migration (or the other way round)."""
    migrate.upgrade(engine)
    with engine.connect() as conn:
        differences = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert differences == []


def test_downgrade_removes_the_table(engine):
    migrate.upgrade(engine)
    with engine.begin() as conn:
        command.downgrade(migrate._config(conn), "base")
    assert "detections" not in sa.inspect(engine).get_table_names()


def test_ensure_schema_migrates_once_per_database(engine, monkeypatch):
    calls = []
    real = migrate.upgrade
    monkeypatch.setattr(migrate, "upgrade", lambda e, revision="head": (calls.append(1), real(e, revision)))
    migrate.forget_migrations()
    assert migrate.ensure_schema(engine) is engine
    migrate.ensure_schema(engine)
    assert len(calls) == 1


def test_old_findings_become_not_blind_when_the_columns_are_added(engine):
    """A finding saved before 0004 was triaged without protection, so it must read as blind = false."""
    with engine.begin() as conn:
        command.upgrade(migrate._config(conn), "0003_create_findings")
        conn.exec_driver_sql(
            "insert into detections (id, endpoint_id, severity_rank, created_at, first_seen_at, last_seen_at, source, dedupe_key, state, duplicate_count, attempts, payload) "
            "values ('d', 'e', 0, '2026-01-01', '2026-01-01', '2026-01-01', 'poll', 'k', 'done', 0, 0, '{}')"
        )
        conn.exec_driver_sql(
            "insert into jobs (id, detection_id, state, priority, attempts, max_attempts, available_at, created_at) "
            "values ('j', 'd', 'succeeded', 0, 1, 3, '2026-01-01', '2026-01-01')"
        )
        conn.exec_driver_sql(
            "insert into findings (id, job_id, detection_id, verdict, confidence, summary, evidence, tool_trace, usage, answer, created_at) "
            "values ('f', 'j', 'd', 'benign', 'high', 's', '[]', '[]', '{}', 'a', '2026-01-01')"
        )
        command.upgrade(migrate._config(conn), "head")
        row = conn.exec_driver_sql("select blind, redaction from findings where id = 'f'").one()
    assert not row[0]
    assert json.loads(row[1]) == {}
