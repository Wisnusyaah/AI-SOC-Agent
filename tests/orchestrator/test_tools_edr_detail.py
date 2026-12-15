"""The detection tools hand the model the whole Falcon alert, not just the fields we map."""

from datetime import datetime, timezone

from src.api.edr import Detection, DetectionType, Process
from src.orchestrator import tools_edr


def _detection(raw):
    return Detection(
        id="cid:ind:aid:1001",
        endpoint_id="dev-001",
        created_at=datetime(2026, 11, 19, 2, 14, tzinfo=timezone.utc),
        detection_type=DetectionType.SUSPICIOUS_ACTIVITY,
        severity="High",
        description="Suspicious PowerShell",
        file_hash="abc123",
        process=Process(pid=4242, name="powershell.exe", path="C:\\x\\powershell.exe", user="jdoe",
                        command_line="powershell.exe -enc AAAA"),
        raw=raw,
    )


class _Client:
    def __init__(self, detection):
        self.detection = detection

    def get_detection_details(self, detection_id):
        return self.detection

    def list_detections(self, endpoint_id=None, limit=50, only_open=False):
        return [self.detection]


FALCON_ALERT = {
    "composite_id": "cid:ind:aid:1001",
    "device": {"device_id": "dev-001", "hostname": "FIN-WS-042", "local_ip": "10.20.1.42"},
    "parent_details": {"cmdline": "winword.exe /n invoice.docm", "filename": "winword.exe"},
    "grandparent_details": {"filename": "explorer.exe"},
    "tactic": "Execution",
    "technique_id": "T1059.001",
}


def test_details_include_the_hostname_and_everything_falcon_reported():
    out = tools_edr.get_detection_details("x", client=_Client(_detection(FALCON_ALERT)))["detection"]
    assert out["hostname"] == "FIN-WS-042"
    alert = out["falcon_alert"]
    assert alert["parent_details"]["cmdline"] == "winword.exe /n invoice.docm"
    assert alert["grandparent_details"]["filename"] == "explorer.exe"
    assert alert["device"]["local_ip"] == "10.20.1.42"
    assert alert["technique_id"] == "T1059.001"
    # the mapped fields are still there
    assert out["process"]["command_line"] == "powershell.exe -enc AAAA" and out["severity"] == "High"


def test_the_list_stays_compact_but_names_the_host():
    out = tools_edr.list_detections(client=_Client(_detection(FALCON_ALERT)))["detections"][0]
    assert out["hostname"] == "FIN-WS-042"
    assert "falcon_alert" not in out


def test_the_list_carries_falcons_status_so_a_verdict_can_be_compared_with_the_analyst():
    closed = tools_edr.list_detections(client=_Client(_detection({**FALCON_ALERT, "status": "closed"})))["detections"][0]
    assert closed["status"] == "closed"
    assert tools_edr.list_detections(client=_Client(_detection(FALCON_ALERT)))["detections"][0]["status"] is None


def test_a_detection_without_a_raw_alert_still_works():
    out = tools_edr.get_detection_details("x", client=_Client(_detection(None)))["detection"]
    assert out["hostname"] is None and "falcon_alert" not in out


def test_long_values_and_lists_are_trimmed():
    raw = {"device": {"hostname": "H"}, "blob": "x" * 5000, "items": list(range(100))}
    alert = tools_edr.get_detection_details("x", client=_Client(_detection(raw)))["detection"]["falcon_alert"]
    assert len(alert["blob"]) < 700 and alert["blob"].endswith("...")
    assert len(alert["items"]) == 25


def test_an_enormous_alert_is_cut_down_to_its_top_level_values():
    raw = {"device": {"hostname": "H"}, "name": "keep me",
           "events": [{"k": "v" * 500} for _ in range(25)] * 6, **{f"section{i}": {"a": "b" * 500} for i in range(60)}}
    detail = tools_edr.get_detection_details("x", client=_Client(_detection(raw)))["detection"]
    assert detail["falcon_alert_truncated"] is True
    assert detail["falcon_alert"] == {"name": "keep me"}


def test_only_open_is_passed_through_to_the_client():
    seen = {}

    class Client:
        def list_detections(self, endpoint_id=None, limit=50, only_open=False):
            seen.update(endpoint_id=endpoint_id, limit=limit, only_open=only_open)
            return []

    tools_edr.list_detections(endpoint_id="dev-001", limit=7, client=Client(), only_open=True)
    assert seen == {"endpoint_id": "dev-001", "limit": 7, "only_open": True}
    tools_edr.list_detections(client=Client())
    assert seen["only_open"] is False


def test_the_list_carries_the_resolution_next_to_the_status():
    closed = {**FALCON_ALERT, "status": "closed", "resolution": "false_positive"}
    out = tools_edr.list_detections(client=_Client(_detection(closed)))["detections"][0]
    assert (out["status"], out["resolution"]) == ("closed", "false_positive")
    assert tools_edr.list_detections(client=_Client(_detection(FALCON_ALERT)))["detections"][0]["resolution"] is None


def test_the_list_names_the_parent_and_grandparent_processes():
    out = tools_edr.list_detections(client=_Client(_detection(FALCON_ALERT)))["detections"][0]
    assert out["parent"] == {"name": "winword.exe"}
    assert out["grandparent"] == {"name": "explorer.exe"}


def test_the_list_says_none_when_falcon_names_no_parent():
    for raw in ({}, {"parent_details": None, "grandparent_details": "?"}, {"parent_details": {"filename": ""}}):
        out = tools_edr.list_detections(client=_Client(_detection(raw)))["detections"][0]
        assert out["parent"] is None and out["grandparent"] is None, raw


def test_the_list_carries_the_process_tree_id():
    out = tools_edr.list_detections(client=_Client(_detection({**FALCON_ALERT, "aggregate_id": "aggind:a:1"})))
    assert out["detections"][0]["aggregate_id"] == "aggind:a:1"


def test_the_list_carries_what_falcon_did():
    alert = {**FALCON_ALERT, "pattern_disposition_description": "Detection, standard detection."}
    out = tools_edr.list_detections(client=_Client(_detection(alert)))
    assert out["detections"][0]["disposition"] == "Detection, standard detection."
