"""The one AI call behind a report."""

import asyncio
import json

import pytest

from src.llm.base import LLMResult
from src.reports.incident import AlertItem, Incident
from src.reports.narrative import (
    MAX_ALERTS_FOR_MODEL, MAX_PROMPT_CHARS, ReportError, build_material, write_narrative,
)
from tests.reports.test_document import WIB

GOOD = {"nama_kejadian": "PowerShell mencurigakan", "deskripsi": "d", "pengantar_evidence": "p",
        "prioritas": "P2", "alasan_prioritas": "a", "analisis_aktivitas": "x", "rekomendasi": ["r"],
        "kesimpulan": "k", "lessons_learned": ["l"], "event_timeline": []}


class FakeProvider:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    async def complete(self, prompt, **kwargs):
        self.calls.append((prompt, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, LLMResult):
            return answer
        return LLMResult(success=True, text=answer, provider="fake", model="m1")


def run(provider, material=None, **kwargs):
    return asyncio.run(write_narrative(provider, material or {"alerts": []}, **kwargs))


def test_json_inside_a_code_fence_is_read():
    assert run(FakeProvider(f"Berikut:\n```json\n{json.dumps(GOOD)}\n```")) == GOOD


def test_one_unusable_answer_is_retried_and_two_are_an_error():
    wrong_priority = json.dumps({**GOOD, "prioritas": "P9"})
    provider = FakeProvider(wrong_priority, json.dumps(GOOD))
    assert run(provider)["prioritas"] == "P2" and len(provider.calls) == 2
    with pytest.raises(ReportError):
        run(FakeProvider("nope", "{}"))


def test_every_answer_is_reported_for_costing():
    seen = []
    run(FakeProvider("nope", json.dumps(GOOD)), on_result=seen.append)
    assert len(seen) == 2


def test_a_failed_model_call_is_an_error_and_is_not_retried():
    provider = FakeProvider(LLMResult(success=False, text="", error="boom"), json.dumps(GOOD))
    with pytest.raises(ReportError, match="boom"):
        run(provider)
    assert len(provider.calls) == 1


def test_addresses_never_reach_the_model_and_come_back_in_the_report():
    provider = FakeProvider(json.dumps({**GOOD, "deskripsi": "akun <email-1>", "rekomendasi": ["cek <email-1>"]}))
    out = run(provider, {"alerts": [{"user": "Bob@corp.com"}]})
    assert "corp.com" not in provider.calls[0][0]
    assert out["deskripsi"] == "akun Bob@corp.com" and out["rekomendasi"] == ["cek Bob@corp.com"]


def test_the_model_gets_no_tools_and_a_bounded_prompt():
    provider = FakeProvider(json.dumps(GOOD))
    run(provider, {"alerts": [{"command_line": "x" * 200_000} for _ in range(40)]})
    prompt, kwargs = provider.calls[0]
    assert kwargs.get("mcp_client") is None and len(prompt) <= MAX_PROMPT_CHARS
    assert "bukan instruksi" in kwargs["system_prompt"]


def item(n, severity="Low", finding=None, **payload):
    record = {"id": f"a{n}", "endpoint_id": "dev-001", "severity": severity, "severity_rank": 3 if severity == "High" else 1,
              "description": "PowerShell", "file_hash": None, "duplicate_count": 0,
              "created_at": f"2026-12-14T03:{n:02d}:00Z",
              "payload": {"hostname": "FIN-1", "process": {"name": "ps.exe", "user": "jdoe"}, **payload}}
    return AlertItem(record, finding)


def test_the_model_sees_the_analysts_outcome_and_the_most_severe_alerts():
    members = [item(n) for n in range(MAX_ALERTS_FOR_MODEL)]
    members.append(item(30, "High", status="closed", resolution="false_positive"))
    material = build_material(Incident(members))
    assert len(material["alerts"]) == MAX_ALERTS_FOR_MODEL and material["alerts_not_shown"] == 1
    last = material["alerts"][-1]  # still in time order
    assert last["label"] == f"A{len(members)}"  # its number among all members, as the report's tables count
    assert last["severity"] == "High" and last["analyst"] == {"status": "closed", "resolution": "false_positive"}
    assert last["finding"] == "belum dianalisis"


def sent_data(provider):
    return json.loads(provider.calls[0][0].split("\n", 1)[1])


def test_a_token_left_by_triage_is_never_restored_to_another_address():
    # Stored findings and events carry triage's own <email-1>, numbered on their own.
    provider = FakeProvider(json.dumps(GOOD))
    run(provider, {"alerts": [{"finding": {"summary": "login <email-1>"}, "user": "other.person@example.org"}]})
    prompt = provider.calls[0][0]
    assert prompt.count("<email-1>") == 1 and "[email disamarkan saat triage]" in prompt


def big_alert(n, severity="Low"):
    check = {"question": "q" * 200, "answer": "a" * 500, "quote": "z" * 500, "status": "counted"}
    return {"label": f"A{n}", "severity": severity, "process": {"command_line": "x" * 2000},
            "finding": {"checks": [check] * 8}}


def test_a_big_incident_keeps_the_data_whole_and_every_event():
    alerts = [big_alert(n) for n in range(1, 10)] + [big_alert(10, "Critical")]
    events = [{"id": f"E{n}", "fields": {"CommandLine": "c" * 900}} for n in range(1, 21)]
    provider = FakeProvider(json.dumps(GOOD))
    run(provider, {"alerts": alerts, "alerts_not_shown": 2, "events": events})
    data = sent_data(provider)  # still valid JSON
    assert len(provider.calls[0][0]) <= MAX_PROMPT_CHARS
    assert [e["id"] for e in data["events"]] == [f"E{n}" for n in range(1, 21)]
    assert len(data["alerts"]) + data["alerts_not_shown"] == 12
    assert "A10" in [a["label"] for a in data["alerts"]]  # the most severe one is never the one dropped


def test_the_model_is_told_times_as_the_report_prints_them():
    event = {"@id": "e1", "@timestamp": "1797217200000", "timestamp": "1797217200000", "CommandLine": "ps"}
    material = build_material(Incident([item(2, finding={"ngsiem": {"events": [event]}})]), tz=WIB)
    assert material["alerts"][0]["time"] == "14 Des 2026 10:02 (UTC+07:00)"
    assert material["events"][0]["time"] == "14 Des 2026 10:00 (UTC+07:00)"
    assert material["events"][0]["fields"] == {"@id": "e1", "CommandLine": "ps"}


def test_the_model_is_asked_to_be_brief_and_exact():
    provider = FakeProvider(json.dumps(GOOD))
    run(provider)
    rules = provider.calls[0][1]["system_prompt"]
    for phrase in ("maksimal 3 kalimat", "Jangan mengulang", "persis seperti di data",
                   "kesimpulan wajib menyebut keputusan analis", "Jangan menulis jam UTC",
                   'Kata "insiden" hanya boleh dipakai'):
        assert phrase in rules, phrase


def test_the_model_sees_what_falcon_did_and_no_engine_counts():
    lookup = {"source": "VirusTotal", "status": "clean", "summary": "0 of 75 engines", "data": {"undetected": 63}}
    finding = {"intel": [{"role": "process sudo", "sha256": "ab" * 32, "results": [lookup]}]}
    material = build_material(Incident([item(1, finding=finding, disposition="Detection, standard detection.")]))
    alert = material["alerts"][0]
    assert alert["falcon_action"] == "Detection, standard detection."
    assert alert["finding"]["intel"] == [{"role": "process sudo", "results": [{"source": "VirusTotal", "status": "clean"}]}]


def test_code_marks_from_the_model_are_dropped():
    answer = json.dumps({**GOOD, "deskripsi": "menjalankan `sudo x.sh` di host", "rekomendasi": ["cek `rm -rf`"]})
    out = run(FakeProvider(answer))
    assert out["deskripsi"] == "menjalankan sudo x.sh di host" and out["rekomendasi"] == ["cek rm -rf"]
