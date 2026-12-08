"""Where NGSIEM evidence is kept: the finding's persisted record and API detail."""

from datetime import timedelta

from src.triage.findings import FindingReader
from src.triage.queue import JobQueue

from tests.detections.test_store import det, make_store  # noqa: F401
from tests.triage.test_queue import FINDING

NGSIEM = {
    "status": "complete",
    "query": 'aid="dev-001" | head(100)',
    "event_count": 1,
    "events": [{"aid": "dev-001", "CommandLine": "powershell.exe"}],
}


def _complete(make_store, **extra):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    finding_id = queue.complete(job["job_id"], "w1", {**FINDING, **extra})
    return store, finding_id


def test_ngsiem_search_round_trips_with_the_finding(make_store):  # noqa: F811
    store, finding_id = _complete(make_store, ngsiem=NGSIEM)
    assert FindingReader(store.engine).get(finding_id)["ngsiem"] == NGSIEM


def test_old_findings_have_no_ngsiem_record(make_store):  # noqa: F811
    store, finding_id = _complete(make_store)
    assert FindingReader(store.engine).get(finding_id)["ngsiem"] is None
