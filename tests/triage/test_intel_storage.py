"""Where intel is kept: the finding's own `intel` column, and the cache table."""

from __future__ import annotations

from datetime import datetime, timedelta

from src.db.engine import session_scope
from src.db.models import IntelLookup
from src.triage.findings import FindingReader
from src.triage.queue import JobQueue

from tests.detections.test_store import det, make_store  # noqa: F401
from tests.triage.test_queue import FINDING

INTEL = [{"sha256": "a" * 64, "role": "process x.exe", "results": []}]


def _complete(make_store, **extra):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    finding_id = queue.complete(job["job_id"], "w1", {**FINDING, **extra})
    return store, finding_id


def test_a_finding_keeps_its_intel_and_the_reader_returns_it(make_store):  # noqa: F811
    store, finding_id = _complete(make_store, intel=INTEL)
    assert FindingReader(store.engine).get(finding_id)["intel"] == INTEL


def test_a_finding_without_intel_reads_as_none(make_store):  # noqa: F811
    store, finding_id = _complete(make_store)
    assert FindingReader(store.engine).get(finding_id)["intel"] is None


def test_an_intel_lookup_row_round_trips(make_store):  # noqa: F811
    store = make_store()
    when = datetime(2026, 12, 2, 10, 0, 0)
    with session_scope(store.engine) as session:
        session.add(IntelLookup(sha256="b" * 64, source="VirusTotal", status="found",
                                summary="3 malicious", data={"x": 1}, checked_at=when))
    with session_scope(store.engine) as session:
        row = session.get(IntelLookup, ("b" * 64, "VirusTotal"))
        assert (row.status, row.summary, row.data, row.checked_at) == ("found", "3 malicious", {"x": 1}, when)
