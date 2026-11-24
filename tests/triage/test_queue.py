"""JobQueue on SQLite and (when reachable) PostgreSQL."""

from __future__ import annotations

import threading
from datetime import timedelta

import pytest
import sqlalchemy as sa

from src.db.models import Finding, Recommendation
from src.db.engine import session_scope
from src.triage.queue import FAILED, QUEUED, RUNNING, SUCCEEDED, JobQueue

# Reuse the backend-parametrised store factory and the detection builder.
from tests.detections.test_store import det, make_store  # noqa: F401


FINDING = {
    "verdict": "benign",
    "confidence": "high",
    "summary": "Admin script",
    "evidence": ["signed by vendor"],
    "tool_trace": [{"kind": "tool", "name": "get_detection_details"}],
    "provider": "test",
    "model": "m",
    "usage": {"total_tokens": 10},
    "answer": "...",
    "duration_seconds": 1.5,
}


@pytest.fixture
def setup(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    return store, queue


def _state_of(store, det_id):
    return store.get(det_id)["state"]


def test_enqueue_makes_one_job_per_new_detection_and_marks_it_queued(setup):
    store, queue = setup
    store.ingest([det("d1"), det("d2", endpoint="dev-002")])
    assert queue.enqueue_new() == 2
    assert queue.enqueue_new() == 0  # nothing new the second time
    assert queue.summary()["states"][QUEUED] == 2
    assert _state_of(store, "d1") == "queued"


def test_duplicates_never_get_a_job(setup):
    store, queue = setup
    store.ingest([det("d1"), det("d2", minutes=5)])  # d2 repeats d1
    assert queue.enqueue_new() == 1
    assert [job["detection_id"] for job in queue.list()] == ["d1"]


def test_most_severe_job_is_claimed_first(setup):
    store, queue = setup
    store.ingest([
        det("low", endpoint="a", severity="Low"),
        det("crit", endpoint="b", severity="Critical"),
        det("med", endpoint="c", severity="Medium"),
    ])
    queue.enqueue_new()
    claimed = queue.claim("w1", limit=3)
    assert [c["detection_id"] for c in claimed] == ["crit", "med", "low"]
    assert all(c["attempts"] == 1 for c in claimed)
    assert claimed[0]["detection"]["process"]["name"] == "powershell.exe"


def test_a_claimed_job_is_not_handed_out_again(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    assert len(queue.claim("w1")) == 1
    assert queue.claim("w2") == []


def test_complete_stores_the_finding_and_marks_the_detection_done(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    finding_id = queue.complete(
        job["job_id"], "w1", FINDING, [{"kind": "monitor", "detail": "Watch the host for a day"}]
    )
    assert finding_id
    assert queue.get(job["job_id"])["state"] == SUCCEEDED
    assert _state_of(store, "d1") == "done"
    with session_scope(store.engine) as session:
        finding = session.get(Finding, finding_id)
        assert (finding.verdict, finding.detection_id, finding.evidence) == ("benign", "d1", ["signed by vendor"])
        recs = session.scalars(sa.select(Recommendation)).all()
        assert [(r.kind, r.status) for r in recs] == [("monitor", "proposed")]


def test_a_worker_that_lost_the_job_cannot_write(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    assert queue.complete(job["job_id"], "someone-else", FINDING) is None
    assert queue.fail(job["job_id"], "someone-else", "boom") is None
    assert queue.heartbeat(job["job_id"], "someone-else") is False
    assert queue.heartbeat(job["job_id"], "w1") is True
    with session_scope(store.engine) as session:
        assert session.scalar(sa.select(sa.func.count()).select_from(Finding)) == 0


def test_a_failed_run_is_retried_then_given_up(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    for attempt in (1, 2):
        job = queue.claim("w1")[0]
        assert job["attempts"] == attempt
        assert queue.fail(job["job_id"], "w1", f"error {attempt}") == QUEUED
        assert _state_of(store, "d1") == "queued"
    job = queue.claim("w1")[0]
    assert queue.fail(job["job_id"], "w1", "error 3") == FAILED
    assert queue.get(job["job_id"])["last_error"] == "error 3"
    assert _state_of(store, "d1") == "failed"
    assert queue.claim("w1") == []


def test_fail_without_retry_gives_up_immediately(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    assert queue.fail(job["job_id"], "w1", "bad config", retry=False) == FAILED
    assert _state_of(store, "d1") == "failed"


def test_a_retry_waits_for_its_backoff(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, retry_base=timedelta(minutes=5))
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    assert queue.fail(job["job_id"], "w1", "boom") == QUEUED
    assert queue.claim("w1") == []  # not available yet


def test_a_dead_workers_job_comes_back_after_the_lease(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, lease=timedelta(seconds=-1), retry_base=timedelta(seconds=0))  # expires at once
    store.ingest([det("d1")])
    queue.enqueue_new()
    first = queue.claim("w1")[0]
    second = queue.claim("w2")[0]  # w1 "died": lease already over
    assert second["job_id"] == first["job_id"] and second["attempts"] == 2
    assert queue.complete(first["job_id"], "w1", FINDING) is None  # w1 woke up too late
    assert queue.complete(second["job_id"], "w2", FINDING)


def test_a_dead_worker_on_the_last_attempt_fails_the_job(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine, lease=timedelta(seconds=-1), max_attempts=2, retry_base=timedelta(seconds=0))
    store.ingest([det("d1")])
    queue.enqueue_new()
    queue.claim("w1")
    queue.claim("w2")  # attempt 2 (the last), then that worker dies too
    assert queue.claim("w3") == []
    assert queue.summary()["states"][FAILED] == 1
    assert _state_of(store, "d1") == "failed"


def test_concurrent_workers_never_share_a_job(make_store):  # noqa: F811
    store = make_store()
    queue = JobQueue(store.engine)
    store.ingest([det(f"d{i}", endpoint=f"dev-{i}") for i in range(12)])
    queue.enqueue_new()
    taken, errors = [], []
    barrier = threading.Barrier(4)

    def work(name):
        try:
            barrier.wait()
            while True:
                got = queue.claim(name, limit=2)
                if not got:
                    return
                taken.extend(job["job_id"] for job in got)
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(f"w{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    assert len(taken) == 12 and len(set(taken)) == 12


def test_running_summary_counts(setup):
    store, queue = setup
    store.ingest([det("d1"), det("d2", endpoint="x")])
    queue.enqueue_new()
    queue.claim("w1")
    states = queue.summary()["states"]
    assert (states[RUNNING], states[QUEUED]) == (1, 1)


def test_complete_stores_blind_and_the_redaction_report(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    report = {"emails_masked": 2, "fields_hidden": 3, "blocked_tools": ["save_case_runbook"]}
    finding_id = queue.complete(job["job_id"], "w1", {**FINDING, "blind": True, "redaction": report})
    with session_scope(store.engine) as session:
        row = session.get(Finding, finding_id)
        assert row.blind is True and row.redaction == report


def test_a_finding_without_them_is_not_blind(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    finding_id = queue.complete(job["job_id"], "w1", FINDING)
    with session_scope(store.engine) as session:
        row = session.get(Finding, finding_id)
        assert row.blind is False and row.redaction == {}


# -- triage again --------------------------------------------------------------------------------
def _finish_one(store, queue, det_id="d1", **kwargs):
    store.ingest([det(det_id, **kwargs)])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    queue.complete(job["job_id"], "w1", FINDING)
    return job


def test_requeue_makes_a_new_job_for_a_finished_detection(setup):
    store, queue = setup
    old = _finish_one(store, queue, severity="Critical")
    new_id = queue.requeue("d1")
    assert new_id and new_id != old["job_id"]
    jobs = queue.list()
    assert sorted(j["state"] for j in jobs) == ["queued", "succeeded"]  # the old job stays
    assert queue.get(new_id)["priority"] == queue.get(old["job_id"])["priority"] > 0
    assert store.get("d1")["state"] == "queued"
    with session_scope(store.engine) as session:
        assert session.scalar(sa.select(sa.func.count()).select_from(Finding)) == 1  # history is kept


def test_a_requeued_job_is_worked_and_gives_a_second_finding(setup):
    store, queue = setup
    _finish_one(store, queue)
    queue.requeue("d1")
    job = queue.claim("w2")[0]
    assert queue.complete(job["job_id"], "w2", FINDING)
    with session_scope(store.engine) as session:
        assert session.scalar(sa.select(sa.func.count()).select_from(Finding)) == 2
    assert store.get("d1")["state"] == "done"


def test_a_failed_detection_can_be_requeued(setup):
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    job = queue.claim("w1")[0]
    queue.fail(job["job_id"], "w1", "boom", retry=False)
    assert store.get("d1")["state"] == "failed"
    assert queue.requeue("d1")


def test_requeue_is_refused_while_a_job_is_active(setup):
    """A second click, or a detection still waiting or running, must not create a second job."""
    store, queue = setup
    store.ingest([det("d1")])
    queue.enqueue_new()
    assert queue.requeue("d1") is None  # waiting
    job = queue.claim("w1")[0]
    assert queue.requeue("d1") is None  # running
    queue.complete(job["job_id"], "w1", FINDING)
    assert queue.requeue("d1")
    assert queue.requeue("d1") is None  # the first click already queued it
    assert len([j for j in queue.list() if j["state"] in ("queued", "running")]) == 1


def test_requeue_of_an_unknown_or_repeat_detection_returns_none(setup):
    store, queue = setup
    assert queue.requeue("nope") is None
    store.ingest([det("d1"), det("d2", minutes=5)])  # d2 repeats d1: never triaged on its own
    assert store.get("d2")["state"] == "duplicate"
    assert queue.requeue("d2") is None
    assert queue.requeue("d1") is None  # still new, not triaged yet
