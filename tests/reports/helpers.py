"""Seeding for the report tests: stored alerts, and findings put there the way the worker does it."""

from src.detections.store import get_store
from src.triage.queue import get_queue
from tests.detections.test_store import det

FINDING = {
    "verdict": "suspicious", "confidence": "medium", "summary": "Encoded PowerShell",
    "evidence": ["-enc"], "tool_trace": [], "provider": "fake", "model": "m1",
    "usage": {"total_tokens": 7}, "answer": "...", "duration_seconds": 2.0,
}


def alert(det_id, tree=None, **kwargs):
    kwargs.setdefault("command", f"cmd {det_id}")  # different commands, so nothing folds by accident
    return dict(det(det_id, **kwargs), aggregate_id=tree)


def triage_all(findings):
    """Give each named alert its finding, in one claim: a claimed job cannot be claimed again."""
    queue = get_queue()
    queue.enqueue_new()
    done = {}
    for job in queue.claim("w1", limit=100):
        det_id = job["detection_id"]
        if det_id in findings:
            done[det_id] = queue.complete(job["job_id"], "w1", {**FINDING, **findings[det_id]},
                                          [{"kind": "investigate", "detail": "Decode it"}])
    assert set(done) == set(findings), f"not triaged: {set(findings) - set(done)}"
    return done


def triage(det_id, **finding):
    return triage_all({det_id: finding})[det_id]


def engine():
    return get_store().engine
