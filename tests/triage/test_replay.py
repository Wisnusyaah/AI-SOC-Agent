import asyncio
import json
from pathlib import Path

import sqlalchemy as sa

from src.db.engine import session_scope
from src.db.models import Detection, Finding
from src.llm.base import LLMResult
from src.triage.replay import ReplayError, load_dataset, run_replay


class FakeProvider:
    provider_id = "fake"

    def __init__(self, verdicts=None):
        self.prompts = []
        self.offered_tools = []
        self.verdicts = list(verdicts or ["inconclusive", "inconclusive"])

    async def complete(self, prompt, **kwargs):
        self.prompts.append(prompt)
        client = kwargs.get("mcp_client")
        if client is not None:
            self.offered_tools = [tool["name"] for tool in await client.list_tools()]
        verdict = {
            "verdict": self.verdicts.pop(0),
            "summary": "Data simulasi belum cukup untuk menyimpulkan.",
            "assessment": {
                "what_happened": "Ada alert simulasi.",
                "rule_fit": {"status": "unclear", "reason": "Bukti simulasi belum cukup."},
                "authorization": "Belum diketahui.",
                "impact": "Belum diketahui.",
                "unknowns": [],
            },
            "checks": [],
            "recommendations": [],
        }
        return LLMResult(
            success=True,
            text=f"```json\n{json.dumps(verdict)}\n```",
            provider="fake",
            model="fake-model",
        )


def test_replay_runs_real_triage_with_local_tools_and_keeps_labels_hidden(tmp_path):
    dataset = Path(__file__).parents[1] / "fixtures" / "triage_replay_sample.json"
    cases = load_dataset(dataset)
    db_path = tmp_path / "replay.db"
    provider = FakeProvider(["true_positive", "false_positive"])

    report = asyncio.run(run_replay(cases, db_path, provider))

    assert len(provider.prompts) == len(cases)
    assert "search_ngsiem" not in provider.offered_tools
    assert set(provider.offered_tools) == {
        "get_detection_details", "get_endpoint_summary", "list_detections", "list_endpoints",
    }
    for prompt in provider.prompts:
        assert "ground_truth" not in prompt
        assert "lab-sample-" not in prompt
        assert '"resolution"' not in prompt
    assert report["metrics"]["model_verdict"] == {
        "compared": 2, "agree": 2, "agreement_percent": 100,
    }
    assert report["metrics"]["after_scoring"]["compared"] == 0
    assert [case["model_agreement"] for case in report["cases"]] == ["agree", "agree"]
    assert [case["final_verdict"] for case in report["cases"]] == ["suspicious", "inconclusive"]

    engine = sa.create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        with session_scope(engine) as session:
            detections = session.scalars(sa.select(Detection)).all()
            findings = session.scalars(sa.select(Finding)).all()
        assert len(detections) == len(cases)
        assert {item.payload["resolution"] for item in detections} == {"true_positive", "false_positive"}
        assert len(findings) == len(cases)
        assert all(item.blind for item in findings)
    finally:
        engine.dispose()


def test_dataset_rejects_ground_truth_inside_alert(tmp_path):
    data = {
        "cases": [{
            "case_id": "case-hidden",
            "ground_truth": "true_positive",
            "alert": {
                "id": "offline:alert:001",
                "endpoint_id": "offline:host:001",
                "created_at": "2026-12-01T10:00:00Z",
                "detection_type": "suspicious_activity",
                "severity": "High",
                "description": "Synthetic alert",
                "ground_truth": "true_positive",
            },
        }],
    }
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    try:
        load_dataset(path)
    except ReplayError as exc:
        assert "keep status, resolution, and ground_truth outside alert" in str(exc)
    else:
        raise AssertionError("label leakage was accepted")


def test_replay_refuses_existing_database(tmp_path):
    from src.triage.replay import _safe_database_path

    existing = tmp_path / "existing.db"
    existing.write_bytes(b"untouched")
    try:
        _safe_database_path(existing)
    except ReplayError as exc:
        assert "already exists" in str(exc)
    else:
        raise AssertionError("existing database was accepted")
    assert existing.read_bytes() == b"untouched"
