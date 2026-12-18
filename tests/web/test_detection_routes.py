"""/api/detections: the Detection page's list and detail."""

from fastapi.testclient import TestClient

from src.ai_controller.web.server import app
from src.detections.store import get_store
from src.triage.queue import get_queue

from tests.detections.test_store import det
from tests.web.helpers import signed_in_client as _client

FINDING = {
    "verdict": "true_positive", "confidence": "medium", "summary": "Encoded PowerShell", "evidence": ["-enc"],
    "tool_trace": [], "provider": "fake", "model": "m1", "usage": {}, "answer": "...", "duration_seconds": 1.0,
    "blind": True,
}


INTEL = [{"sha256": "ab" * 32, "role": "process bundle.exe",
          "results": [{"source": "VirusTotal", "status": "found", "summary": "3 malicious, 0 suspicious of 70 engines"}]}]
NGSIEM = {"status": "complete", "query": 'aid="dev-001" | head(100)', "event_count": 1,
          "events": [{"aid": "dev-001", "CommandLine": "powershell.exe"}]}


def _seed(**finding):
    """d1 triaged, d2 waiting, d1b a repeat of d1."""
    store, queue = get_store(), get_queue()
    store.ingest([
        {**det("cid:ind:aid:1001", minutes=0), "hostname": "FIN-WS-042", "status": "closed", "resolution": "false_positive"},
        det("d1b", minutes=5),
        det("d2", endpoint="dev-002", severity="Low"),
    ])
    queue.enqueue_new()
    job = next(j for j in queue.claim("w1", limit=5) if j["detection_id"] == "cid:ind:aid:1001")
    queue.complete(job["job_id"], "w1", {**FINDING, **finding}, [{"kind": "investigate", "detail": "Decode it"}])
    return job["job_id"]


def test_the_detection_api_needs_a_login():
    response = TestClient(app, base_url="https://testserver").get("/api/detections")
    assert response.status_code in (401, 403)


def test_the_list_has_rows_counts_total_and_agreement(tmp_path):
    client = _client(tmp_path)
    _seed()
    body = client.get("/api/detections").json()
    assert body["success"] is True and body["total"] == 2
    assert {row["id"] for row in body["detections"]} == {"cid:ind:aid:1001", "d2"}
    assert body["counts"]["all"] == 2 and body["counts"]["true_positive"] == 1 and body["counts"]["untriaged"] == 1
    assert body["agreement"]["compared"] == 1


def test_filter_and_search_are_applied_by_the_server(tmp_path):
    client = _client(tmp_path)
    _seed()
    untriaged = client.get("/api/detections", params={"filter": "untriaged"}).json()
    assert [row["id"] for row in untriaged["detections"]] == ["d2"]
    found = client.get("/api/detections", params={"q": "fin-ws"}).json()
    assert [row["id"] for row in found["detections"]] == ["cid:ind:aid:1001"]
    low = client.get("/api/detections", params={"severity": "low"}).json()
    assert [row["id"] for row in low["detections"]] == ["d2"]
    high_plus = client.get("/api/detections", params={"severity": "high_plus"}).json()
    assert [row["id"] for row in high_plus["detections"]] == ["cid:ind:aid:1001"]
    open_only = client.get("/api/detections", params={"falcon_status": "open"}).json()
    assert [row["id"] for row in open_only["detections"]] == ["d2"]
    closed_only = client.get("/api/detections", params={"falcon_status": "closed"}).json()
    assert [row["id"] for row in closed_only["detections"]] == ["cid:ind:aid:1001"]


def test_a_bad_filter_is_400_and_paging_is_validated(tmp_path):
    client = _client(tmp_path)
    assert client.get("/api/detections", params={"filter": "bogus"}).status_code == 400
    assert client.get("/api/detections", params={"limit": 0}).status_code == 422
    assert client.get("/api/detections", params={"limit": 501}).status_code == 422
    assert client.get("/api/detections", params={"offset": -1}).status_code == 422


def test_the_detail_returns_the_three_statuses(tmp_path):
    client = _client(tmp_path)
    _seed()
    detail = client.get("/api/detections/cid:ind:aid:1001").json()["detection"]
    assert detail["falcon"]["status"] == "closed" and detail["falcon"]["label"] == "benign"
    assert detail["triage"]["job"]["state"] == "succeeded"
    assert detail["finding"]["verdict"] == "true_positive" and detail["finding"]["recommendations"][0]["detail"] == "Decode it"
    assert detail["repeats"]["count"] == 1


def test_a_repeat_points_to_its_original(tmp_path):
    client = _client(tmp_path)
    _seed()
    assert client.get("/api/detections/d1b").json()["detection"]["duplicate_of"] == "cid:ind:aid:1001"


def test_an_unknown_detection_is_404(tmp_path):
    client = _client(tmp_path)
    assert client.get("/api/detections/nope").status_code == 404


def test_a_detection_id_with_slashes_works(tmp_path):
    client = _client(tmp_path)
    get_store().ingest([det("tenant/ind:aid:7")])
    response = client.get("/api/detections/tenant/ind:aid:7")
    assert response.status_code == 200 and response.json()["detection"]["id"] == "tenant/ind:aid:7"


def test_the_detail_finding_carries_the_intel_the_model_was_shown(tmp_path):
    client = _client(tmp_path)
    _seed(intel=INTEL)
    assert client.get("/api/detections/cid:ind:aid:1001").json()["detection"]["finding"]["intel"] == INTEL


def test_a_finding_without_a_lookup_has_no_intel(tmp_path):
    client = _client(tmp_path)
    _seed()
    assert client.get("/api/detections/cid:ind:aid:1001").json()["detection"]["finding"]["intel"] is None


def test_the_detail_finding_carries_the_ngsiem_search_and_events(tmp_path):
    client = _client(tmp_path)
    _seed(ngsiem=NGSIEM)
    assert client.get("/api/detections/cid:ind:aid:1001").json()["detection"]["finding"]["ngsiem"] == NGSIEM


def test_alerts_per_day_is_not_mistaken_for_a_detection_id(tmp_path):
    client = _client(tmp_path)
    _seed()
    body = client.get("/api/detection-store/daily").json()
    assert body["success"] is True and len(body["days"]) == 7
    assert set(body["days"][0]) == {"date", "count"}
    assert len(client.get("/api/detection-store/daily", params={"days": 30}).json()["days"]) == 30
    for bad in (0, 31):
        assert client.get("/api/detection-store/daily", params={"days": bad}).status_code == 422
