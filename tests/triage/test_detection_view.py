"""DetectionView: every stored detection with its latest finding. Runs on SQLite and, when reachable, PostgreSQL."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa

from src.db.engine import session_scope
from src.db.models import Finding
from src.triage.detection_view import FILTERS, DetectionView
from src.triage.findings import FindingReader
from src.triage.queue import JobQueue

from tests.detections.test_store import det, make_store  # noqa: F401

FINDING = {
    "verdict": "suspicious", "confidence": "medium", "summary": "Encoded PowerShell",
    "evidence": ["-enc"], "tool_trace": [{"name": "get_detection_details"}], "provider": "fake", "model": "m1",
    "usage": {"total_tokens": 7}, "answer": "...", "duration_seconds": 2.0, "blind": True,
}
BASE = datetime(2026, 11, 25, 8, 0)


@pytest.fixture
def world(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    return store, queue, DetectionView(store.engine)


def claim_job(queue, detection_id):
    """Queue what is new, take the job of one detection and hand every other job back."""
    queue.enqueue_new()
    queue.requeue(detection_id)  # no-op the first time: enqueue_new already made the job
    claimed = queue.claim("w1", limit=50)
    for other in claimed:
        if other["detection_id"] != detection_id:
            queue.release(other["job_id"], "w1")
    return next(j for j in claimed if j["detection_id"] == detection_id)


def triage(queue, detection_id, verdict="suspicious", minutes=0, recs=None, **extra):
    """Run one job for a detection to its end, like the worker does, and stamp the finding's time."""
    job = claim_job(queue, detection_id)
    finding_id = queue.complete(job["job_id"], "w1", {**FINDING, "verdict": verdict, **extra}, recs or [])
    with session_scope(queue.engine) as session:
        session.execute(sa.update(Finding).where(Finding.id == finding_id).values(created_at=BASE + timedelta(minutes=minutes)))
    return finding_id


def with_payload(item, **fields):
    return {**item, **fields}


def test_lists_every_detection_and_folds_repeats(world):
    store, queue, view = world
    store.ingest([det("d1", minutes=0), det("d1b", minutes=5), det("d2", endpoint="dev-002")])
    data = view.list()
    assert data["total"] == 2
    assert {row["id"] for row in data["detections"]} == {"d1", "d2"}
    by_id = {row["id"]: row for row in data["detections"]}
    assert by_id["d1"]["duplicate_count"] == 1
    assert by_id["d2"]["finding"] is None


def test_the_latest_finding_decides_the_verdict_and_counts_once(world):
    store, queue, view = world
    store.ingest([det("d1")])
    triage(queue, "d1", verdict="benign", minutes=0)
    triage(queue, "d1", verdict="suspicious", minutes=10)
    data = view.list()
    assert data["detections"][0]["finding"]["verdict"] == "suspicious"
    assert data["counts"]["suspicious"] == 1 and data["counts"]["benign"] == 0


def test_filters_untriaged_and_by_verdict(world):
    store, queue, view = world
    store.ingest([det("d1"), det("d2", endpoint="b"), det("d3", endpoint="c")])
    triage(queue, "d1", verdict="suspicious")
    job = claim_job(queue, "d3")
    queue.fail(job["job_id"], "w1", "boom", retry=False)  # d3 fails for good: still no finding
    assert store.get("d3")["state"] == "failed"
    untriaged = view.list(filter="untriaged")
    assert {row["id"] for row in untriaged["detections"]} == {"d2", "d3"}
    assert [row["id"] for row in view.list(filter="suspicious")["detections"]] == ["d1"]
    assert view.list()["counts"]["all"] == 3


def test_total_and_counts_do_not_depend_on_the_page(world):
    store, queue, view = world
    store.ingest([det(f"d{i}", endpoint=f"h{i}", minutes=i) for i in range(5)])
    full = view.list(limit=50)
    page = view.list(limit=2, offset=2)
    last = view.list(limit=2, offset=4)
    assert len(page["detections"]) == 2 and page["total"] == 5
    assert page["counts"] == full["counts"]
    assert len(last["detections"]) == 1


def test_search_matches_description_host_and_id(world):
    store, queue, view = world
    store.ingest([
        with_payload(det("cid:ind:aid:1", endpoint="dev-001", description="Credential dumping tool"), hostname="FIN-WS-042"),
        det("other", endpoint="dev-002", description="Unsigned binary"),
    ])
    assert [r["id"] for r in view.list(q="credential")["detections"]] == ["cid:ind:aid:1"]
    assert [r["id"] for r in view.list(q="fin-ws")["detections"]] == ["cid:ind:aid:1"]
    assert [r["id"] for r in view.list(q="aid:1")["detections"]] == ["cid:ind:aid:1"]
    assert view.list(q="a'b")["total"] == 0  # a quote is plain text, not an error


def test_percent_and_underscore_in_the_search_match_only_themselves(world):
    store, queue, view = world
    store.ingest([
        det("d1", endpoint="a", description="disk 100% full"),
        det("d2", endpoint="b", description="disk 1000 full"),
        det("d3", endpoint="c", description="tool a_c ran"),
        det("d4", endpoint="d", description="tool abc ran"),
    ])
    assert [r["id"] for r in view.list(q="100%")["detections"]] == ["d1"]  # an open wildcard would match d2 too
    assert [r["id"] for r in view.list(q="a_c")["detections"]] == ["d3"]  # an open wildcard would match d4 too


def test_agreement_matches_the_findings_summary(world):
    store, queue, view = world
    store.ingest([with_payload(det("d1"), status="closed", resolution="false_positive")])
    triage(queue, "d1", verdict="true_positive")
    data = view.list()
    assert data["agreement"] == FindingReader(store.engine).summary()["agreement"]
    assert data["agreement"]["compared"] == 1
    assert data["detections"][0]["finding"]["agreement"] == "differs"


def test_a_thin_payload_does_not_break_a_row(world):
    store, queue, view = world
    thin = det("d1")
    thin.pop("process")
    store.ingest([thin])
    row = view.list()["detections"][0]
    assert row["hostname"] is None
    assert row["falcon"] == {"status": None, "resolution": None}


def test_detail_has_the_three_statuses_history_and_repeats(world):
    store, queue, view = world
    store.ingest([with_payload(det("d1", minutes=0), status="in_progress"), det("d1b", minutes=5)])
    triage(queue, "d1", verdict="benign", minutes=0)
    newer = triage(queue, "d1", verdict="suspicious", minutes=10, recs=[{"kind": "investigate", "detail": "Decode it"}])
    detail = view.get("d1")
    assert detail["falcon"]["status"] == "in_progress" and detail["falcon"]["last_seen_at"]
    assert detail["triage"]["state"] == "done" and detail["triage"]["job"]["state"] == "succeeded"
    assert detail["finding"]["id"] == newer
    assert detail["finding"]["recommendations"][0]["detail"] == "Decode it"
    assert len(detail["history"]) == 1 and detail["history"][0]["verdict"] == "benign"
    assert detail["repeats"]["count"] == 1 and detail["duplicate_of"] is None


def test_detail_of_a_folded_repeat_points_to_the_original(world):
    store, queue, view = world
    store.ingest([det("d1", minutes=0), det("d1b", minutes=5)])
    assert view.get("d1b")["duplicate_of"] == "d1"


def test_detail_of_an_unknown_id_is_none(world):
    assert world[2].get("nope") is None


def test_an_unknown_filter_is_refused(world):
    with pytest.raises(ValueError):
        world[2].list(filter="bogus")
    assert FILTERS[:2] == ("all", "untriaged")


ASSESSED = {
    "assessment": {
        "what_happened": "a",
        "rule_fit": {"status": "unclear", "reason": "d"},
        "authorization": "b",
        "impact": "c",
        "unknowns": [],
    },
    "checks": [{"id": "izin", "question": "?", "mandatory": True, "status": "unknown", "answer": "", "quote": ""}],
    "extra_findings": [{"finding": "f", "quote": "q", "verified": False}],
    "checks_answered": 3, "checks_total": 5, "model_verdict": "benign",
    "verdict_note": "Cek wajib belum ada buktinya: izin.", "skill": "dlp-removal", "skill_hash": "abc123def456",
}


def test_the_assessment_is_stored_and_read_back(world):
    store, queue, view = world
    store.ingest([det("d1")])
    finding_id = triage(queue, "d1", verdict="suspicious", **ASSESSED)
    row = view.list()["detections"][0]["finding"]
    assert (row["percent"], row["checks_answered"], row["checks_total"]) == (60, 3, 5)
    full = view.get("d1")["finding"]
    for key, value in ASSESSED.items():
        assert full[key] == value, key
    assert full["percent"] == 60
    brief = FindingReader(store.engine).list()[0]
    assert brief["id"] == finding_id and brief["percent"] == 60 and brief["verdict_note"] == ASSESSED["verdict_note"]


def test_a_finding_without_an_assessment_has_no_percentage(world):
    store, queue, view = world
    store.ingest([det("d1")])
    triage(queue, "d1")
    assert view.list()["detections"][0]["finding"]["percent"] is None
    full = view.get("d1")["finding"]
    assert full["percent"] is None and full["checks"] is None and full["confidence"] == "medium"


def test_a_suspicious_verdict_is_not_compared_with_the_analyst(world):
    store, queue, view = world
    store.ingest([with_payload(det("d1"), status="closed", resolution="false_positive")])
    triage(queue, "d1", verdict="suspicious")
    data = view.list()
    assert data["detections"][0]["finding"]["agreement"] is None
    assert data["agreement"] == {"compared": 0, "agree": 0, "not_compared": 1}
