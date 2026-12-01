"""/api/triage: read-only view of jobs and findings."""

from fastapi.testclient import TestClient

from src.ai_controller.web.server import app
from src.detections.store import get_store
from src.triage.queue import get_queue

from tests.detections.test_store import det
from tests.web.helpers import signed_in_client as _client

FINDING = {
    "verdict": "suspicious", "confidence": "medium", "summary": "Encoded PowerShell",
    "evidence": ["-enc"], "tool_trace": [{"name": "get_detection_details"}], "provider": "fake", "model": "m1",
    "usage": {"total_tokens": 7}, "answer": "...", "duration_seconds": 2.0,
}


def _seed():
    store, queue = get_store(), get_queue()
    store.ingest([det("d1"), det("d2", endpoint="dev-002", severity="Low")])
    queue.enqueue_new()
    job = queue.claim("w1", limit=1)[0]  # d1 (more severe)
    finding_id = queue.complete(job["job_id"], "w1", FINDING, [{"kind": "investigate", "detail": "Decode it"}])
    return job["job_id"], finding_id


def test_the_triage_api_needs_a_login():
    response = TestClient(app, base_url="https://testserver").get("/api/triage/summary")
    assert response.status_code in (401, 403)


def test_summary_counts_jobs_and_verdicts(tmp_path):
    client = _client(tmp_path)
    _seed()
    body = client.get("/api/triage/summary").json()
    assert body["jobs"]["states"]["succeeded"] == 1 and body["jobs"]["states"]["queued"] == 1
    assert body["findings"]["verdicts"]["suspicious"] == 1 and body["findings"]["open_recommendations"] == 1


def test_jobs_can_be_filtered_and_fetched(tmp_path):
    client = _client(tmp_path)
    job_id, _ = _seed()
    queued = client.get("/api/triage/jobs", params={"state": "queued"}).json()
    assert queued["count"] == 1 and queued["jobs"][0]["detection_id"] == "d2"
    assert client.get(f"/api/triage/jobs/{job_id}").json()["job"]["state"] == "succeeded"
    assert client.get("/api/triage/jobs/nope").status_code == 404
    assert client.get("/api/triage/jobs", params={"state": "bogus"}).status_code == 400


def test_findings_list_and_detail_include_the_advice(tmp_path):
    client = _client(tmp_path)
    _, finding_id = _seed()
    listing = client.get("/api/triage/findings", params={"verdict": "suspicious"}).json()
    assert listing["count"] == 1
    row = listing["findings"][0]
    assert (row["detection_id"], row["endpoint_id"], row["severity"]) == ("d1", "dev-001", "High")
    assert "evidence" not in row  # the list is brief

    detail = client.get(f"/api/triage/findings/{finding_id}").json()["finding"]
    assert detail["evidence"] == ["-enc"] and detail["model"] == "m1"
    assert [(r["kind"], r["status"]) for r in detail["recommendations"]] == [("investigate", "proposed")]

    assert client.get("/api/triage/findings", params={"verdict": "benign"}).json()["count"] == 0
    assert client.get("/api/triage/findings", params={"endpoint_id": "dev-001"}).json()["count"] == 1
    assert client.get("/api/triage/findings", params={"verdict": "bogus"}).status_code == 400
    assert client.get("/api/triage/findings/nope").status_code == 404


def test_there_is_no_way_to_change_anything_through_the_api(tmp_path):
    client = _client(tmp_path)
    _, finding_id = _seed()
    assert client.post("/api/triage/jobs").status_code in (404, 405)
    assert client.delete(f"/api/triage/findings/{finding_id}").status_code in (404, 405)


def test_a_finding_shows_the_status_falcon_gave_the_alert(tmp_path):
    client = _client(tmp_path)
    store, queue = get_store(), get_queue()
    store.ingest([dict(det("d9", endpoint="dev-009"), status="closed")])
    queue.enqueue_new()
    job = queue.claim("w1", limit=1)[0]
    finding_id = queue.complete(job["job_id"], "w1", FINDING)
    row = client.get("/api/triage/findings").json()["findings"][0]
    assert row["falcon_status"] == "closed"
    assert client.get(f"/api/triage/findings/{finding_id}").json()["finding"]["falcon_status"] == "closed"


# -- agreement with the analyst ----------------------------------------------------------------
def _finish(det_id, *, blind, verdict="suspicious", **alert):
    """Store an alert (with what the analyst did) and a finished finding for it."""
    store, queue = get_store(), get_queue()
    store.ingest([dict(det(det_id, endpoint=f"e-{det_id}"), **alert)])
    queue.enqueue_new()
    job = queue.claim("w1", limit=1)[0]
    redaction = {"emails_masked": 1, "fields_hidden": 2, "blocked_tools": []}
    return queue.complete(job["job_id"], "w1", {**FINDING, "verdict": verdict, "blind": blind, "redaction": redaction})


FALSE_POSITIVE = {"status": "closed", "resolution": "false_positive"}


def test_a_non_blind_finding_never_reports_agreement(tmp_path):
    client = _client(tmp_path)
    finding_id = _finish("n1", blind=False, verdict="benign", **FALSE_POSITIVE)
    row = client.get("/api/triage/findings").json()["findings"][0]
    assert row["blind"] is False and row["agreement"] is None  # it saw the answer: proves nothing
    assert row["analyst"] == {"status": "closed", "resolution": "false_positive", "label": "benign"}
    assert client.get(f"/api/triage/findings/{finding_id}").json()["finding"]["agreement"] is None


def test_a_blind_finding_is_compared_with_the_analyst(tmp_path):
    client = _client(tmp_path)
    _finish("a1", blind=True, verdict="benign", **FALSE_POSITIVE)
    _finish("a2", blind=True, verdict="true_positive", **FALSE_POSITIVE)
    by_id = {f["detection_id"]: f for f in client.get("/api/triage/findings").json()["findings"]}
    assert by_id["a1"]["agreement"] == "agree" and by_id["a2"]["agreement"] == "differs"
    detail = client.get(f"/api/triage/findings/{by_id['a2']['id']}").json()["finding"]
    assert detail["blind"] is True
    assert detail["redaction"] == {"emails_masked": 1, "fields_hidden": 2, "blocked_tools": []}


def test_the_summary_counts_compared_and_agreeing(tmp_path):
    client = _client(tmp_path)
    _finish("s1", blind=True, verdict="benign", **FALSE_POSITIVE)                      # agree
    _finish("s2", blind=True, verdict="true_positive", **FALSE_POSITIVE)               # differs
    _finish("s3", blind=True, verdict="inconclusive", **FALSE_POSITIVE)                # not counted
    _finish("s4", blind=False, verdict="benign", **FALSE_POSITIVE)                     # not blind: not counted
    _finish("s5", blind=True, verdict="benign", status="new")                          # no analyst outcome
    assert client.get("/api/triage/summary").json()["findings"]["agreement"] == {"compared": 2, "agree": 1, "not_compared": 2}


# -- triage again -------------------------------------------------------------------------------
def test_triage_again_needs_a_login():
    response = TestClient(app, base_url="https://testserver").post("/api/triage/detections/d1/retriage")
    assert response.status_code in (401, 403)


def test_triage_again_queues_a_new_job(tmp_path):
    client = _client(tmp_path)
    _seed()  # d1 finished
    response = client.post("/api/triage/detections/d1/retriage")
    assert response.status_code == 200 and response.json()["success"] is True
    job = client.get(f"/api/triage/jobs/{response.json()['job_id']}").json()["job"]
    assert job["state"] == "queued" and job["detection_id"] == "d1"


def test_triage_again_explains_why_it_was_refused(tmp_path):
    client = _client(tmp_path)
    _seed()
    assert client.post("/api/triage/detections/nope/retriage").status_code == 404
    assert client.post("/api/triage/detections/d1/retriage").status_code == 200
    again = client.post("/api/triage/detections/d1/retriage")
    assert again.status_code == 409 and "already" in again.json()["detail"]
    waiting = client.post("/api/triage/detections/d2/retriage")  # d2 is still queued from the seed
    assert waiting.status_code == 409


def test_the_agreement_counts_each_alert_once_by_its_latest_blind_finding(tmp_path):
    client = _client(tmp_path)
    _finish("r1", blind=True, verdict="benign", **FALSE_POSITIVE)        # agrees...
    _finish("r2", blind=True, verdict="benign", **FALSE_POSITIVE)
    queue = get_queue()
    assert queue.requeue("r1")                                           # ...then the same alert is triaged again
    job = queue.claim("w2", limit=1)[0]
    queue.complete(job["job_id"], "w2", {**FINDING, "verdict": "true_positive", "blind": True})  # and now differs
    agreement = client.get("/api/triage/summary").json()["findings"]["agreement"]
    assert agreement == {"compared": 2, "agree": 1, "not_compared": 0}   # 2 alerts, not 3 findings
