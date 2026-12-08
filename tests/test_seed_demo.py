"""The demo data script: covers what the pages must show, and never touches an existing store."""

import pytest
import sqlalchemy as sa

from scripts.seed_demo import seed
from src.db.engine import get_engine, reset_engine, session_scope
from src.db.models import Detection, Finding, Job
from src.triage.verdict import VERDICTS


def test_it_creates_every_case_the_pages_show(tmp_path):
    path = tmp_path / "demo.db"
    seed(path)
    engine = get_engine(f"sqlite:///{path.as_posix()}")
    try:
        with session_scope(engine) as session:
            findings = session.scalars(sa.select(Finding)).all()
            states = set(session.scalars(sa.select(Detection.state)).all())
            jobs = set(session.scalars(sa.select(Job.state)).all())
        assert {f.verdict for f in findings} == set(VERDICTS)
        assert any(not f.checks_total for f in findings), "a finding from before checks existed"
        assert {"done", "failed", "queued", "new", "duplicate"} <= states
        assert {"succeeded", "failed", "queued"} <= jobs
    finally:
        reset_engine()


def test_it_refuses_a_file_that_exists(tmp_path):
    path = tmp_path / "real.db"
    path.write_bytes(b"do not touch")
    with pytest.raises(FileExistsError):
        seed(path)
    assert path.read_bytes() == b"do not touch"
