"""The chapters of a report: facts printed from data, narrative taken from the model."""

from datetime import datetime, timedelta, timezone

from src.reports.document import MISSING, NOT_ANALYSED, build_document, format_time
from src.reports.incident import AlertItem, Incident

WIB = timezone(timedelta(hours=7))
EVENT_MS = 1_797_217_200_000  # 2026-12-14T03:00:00Z is 1797217200

NARRATIVE = {"nama_kejadian": "PowerShell mencurigakan", "deskripsi": "Cerita.", "pengantar_evidence": "Pengantar.",
             "prioritas": "P2", "alasan_prioritas": "Alasan.", "analisis_aktivitas": "Analisis.",
             "rekomendasi": ["Disarankan isolasi host."], "kesimpulan": "Simpulan.",
             "lessons_learned": ["Pelajaran."], "event_timeline": []}

FINDING = {"verdict": "suspicious", "created_at": "2026-12-14T03:10:00Z", "evidence": ["-enc"],
           "checks": [{"question": "Encoded?", "answer": "Ya", "quote": "-enc", "status": "counted"}],
           "intel": [{"role": "process", "sha256": "ab" * 32,
                      "results": [{"source": "virustotal", "status": "not_found", "summary": "tidak ada"}]}],
           "ngsiem": {"events": [{"@id": "e1", "@timestamp": str(EVENT_MS), "#event_simpleName": "ProcessRollup2",
                                  "CommandLine": "powershell -enc AAAA"}]}}


def item(n, severity="High", rank=3, finding=None, process=True, repeats=0, **payload):
    data = {"hostname": "FIN-1", **payload}
    if process:
        data["process"] = {"name": "powershell.exe", "command_line": "powershell -enc AAAA", "user": "jdoe"}
    record = {"id": f"a{n}", "endpoint_id": "dev-001", "severity": severity, "severity_rank": rank,
              "description": f"Alert {n}", "file_hash": "abc123", "duplicate_count": repeats,
              "created_at": f"2026-12-14T03:{n:02d}:00Z", "first_seen_at": f"2026-12-14T03:{n:02d}:30Z",
              "last_seen_at": "2026-12-14T04:00:00Z", "payload": data}
    return AlertItem(record, finding)


def incident():
    return Incident([item(1, finding=FINDING), item(2, "Critical", 4, process=False, repeats=2)])


def build(narrative=NARRATIVE, members=None, **kwargs):
    kwargs.setdefault("refreshed", True)
    kwargs.setdefault("tz", WIB)
    return build_document(members or incident(), narrative, **kwargs)


def section(doc, number):
    return next(s for s in doc["sections"] if s["number"] == number)


def tables(doc, number):
    return [b for b in section(doc, number)["blocks"] if b["type"] == "table"]


def words(doc, number):
    return str(section(doc, number)["blocks"])


def test_chapters_follow_the_agreed_outline():
    doc = build()
    assert [s["number"] for s in doc["sections"]] == ["1", "2", "3", "4", "4.1", "4.1.1", "4.1.2",
                                                      "4.2", "4.2.1", "4.3", "4.3.1", "4.4", "5", "6"]
    assert [s["title"] for s in doc["sections"]] == [
        "Deskripsi Kejadian", "User Terdampak", "Timeline", "Penanganan Alert", "Identifikasi",
        "Pemberitahuan Awal PowerShell mencurigakan", "Analisis Awal dan Pengumpulan Evidence", "Triase",
        "Penentuan Severity dan Prioritas", "Investigasi", "Analisis Aktivitas",
        "Rekomendasi Remediasi", "Kesimpulan", "Lessons Learned"]
    assert doc["title"] == "Laporan Alert: PowerShell mencurigakan" and doc["notice"] is None
    assert "tiket" not in str(doc).lower() and "insiden" not in str(doc).lower()


def test_time_is_written_in_the_given_zone():
    assert format_time(datetime(2026, 12, 14, 3, 2), WIB) == "14 Des 2026 10:02 (UTC+07:00)"
    assert format_time("2026-12-14T03:02:00Z", WIB) == "14 Des 2026 10:02 (UTC+07:00)"
    assert format_time(None, WIB) == MISSING


def table(doc, number, first_column):
    return next(t for t in tables(doc, number) if t["head"][0] == first_column)


def test_missing_data_is_named_not_left_blank():
    doc = build()
    assert ["jdoe", "FIN-1", "1"] in tables(doc, "2")[0]["rows"]
    assert [MISSING, "FIN-1", "1"] in tables(doc, "2")[0]["rows"]
    for part in doc["sections"]:
        for block in part["blocks"]:
            cells = [c for row in block.get("rows", []) for c in row] + block.get("items", []) + [block.get("text", "-")]
            assert all(isinstance(c, str) and c.strip() for c in cells), (part["number"], block)


def test_all_alerts_are_in_one_table_with_what_falcon_did():
    members = Incident([item(1, finding=FINDING, disposition="Detection, standard detection."),
                        item(2, "Critical", 4, process=False, repeats=2)])
    doc = build(members=members)
    alerts = table(doc, "4.1.2", "Alert")
    assert alerts["head"] == ["Alert", "Jam", "Akun", "Command line", "Aksi Falcon"]
    assert alerts["rows"] == [
        ["A1", "14 Des 2026 10:01:00 (UTC+07:00)", "jdoe", "powershell -enc AAAA", "Detection, standard detection"],
        ["A2 (berulang 2 kali)", "14 Des 2026 10:02:00 (UTC+07:00)", MISSING, MISSING, MISSING],
    ]
    assert len(tables(doc, "4.1.2")) == 2  # the alerts and the hashes, nothing per alert


def intel(role, digest, *results):
    return {"role": role, "sha256": digest, "results": [dict(zip(("source", "status", "summary"), r)) for r in results]}


def test_each_file_is_one_line_however_many_alerts_and_sources_name_it():
    clean = ("VirusTotal", "clean", "0 malicious of 75 engines")
    unknown = ("ThreatFox", "not_found", "not found")
    first = {**FINDING, "intel": [intel("process sudo", "a" * 64, clean, unknown), intel("parent zsh", "b" * 64, unknown)]}
    second = {**FINDING, "intel": [intel("process sudo", "a" * 64, clean, unknown),
                                   intel("process x", "c" * 64, ("ThreatFox", "found", "Agent Tesla"), clean)]}
    third = item(3)
    third.record["file_hash"] = "d" * 64  # never looked up
    doc = build(members=Incident([item(1, finding=first), item(2, finding=second), third]))
    hashes = table(doc, "4.1.2", "File")
    assert hashes["head"] == ["File", "SHA-256", "Hasil cek"]
    assert hashes["rows"] == [
        ["process sudo", "a" * 64, "bersih (VirusTotal: 0 malicious of 75 engines)"],
        ["parent zsh", "b" * 64, "tidak dikenal sumber intel"],
        ["process x", "c" * 64, "TERDETEKSI (ThreatFox: Agent Tesla)"],
        ["A1, A2", "abc123", "tidak dicek"],
        ["A3", "d" * 64, "tidak dicek"],
    ]


def test_the_triage_checklist_is_not_copied_into_the_report():
    checks = [{"question": "Akun baru?", "answer": "Ya", "quote": "net user hacker /add", "status": "unverified"}]
    doc = build(members=Incident([item(1, finding={**FINDING, "checks": checks, "evidence": ["-enc dari bukti"]})]))
    text = str(doc)
    assert "net user hacker" not in text and "Akun baru?" not in text and "-enc dari bukti" not in text


def test_severity_is_the_highest_and_priority_is_the_models():
    assert tables(build(), "4.2.1")[0]["head"] == ["Severity tertinggi", "Prioritas"]
    assert tables(build(), "4.2.1")[0]["rows"] == [["Critical", "P2"]]


def test_an_untriaged_alert_is_marked():
    rows = tables(build(), "5")[0]["rows"]
    assert rows[0][1] == "Suspicious" and rows[1][1] == NOT_ANALYSED


def test_the_analysts_outcome_is_shown_beside_the_agents():
    members = Incident([item(1, finding=FINDING, status="closed", resolution="false_positive")])
    assert tables(build(members=members), "5")[0]["rows"] == [["A1", "Suspicious", "closed (false positive)"]]


def event(n, command, seconds, **fields):
    return {"@id": f"e{n}", "@timestamp": str(EVENT_MS + seconds * 1000), "CommandLine": command,
            "#event_simpleName": "ProcessRollup2", **fields}


def timeline(events, picks, members=None):
    finding = {**FINDING, "ngsiem": {"events": events}}
    narrative = {**NARRATIVE, "event_timeline": [{"id": i, "keterangan": k} for i, k in picks]}
    members = members or [item(1, finding=finding)]
    return tables(build(narrative, Incident(members)), "3")[0]["rows"]


def test_the_timeline_holds_what_happened_on_the_host_one_line_per_process():
    events = [event(1, "sudo uninstall.sh", 5, TargetProcessId="10"), event(2, "sudo  uninstall.sh", 6, TargetProcessId="10"),
              event(3, "rm -rf app", 9, TargetProcessId="11")]
    rows = timeline(events, [("E1", "Skrip dijalankan"), ("E2", "lagi"), ("E3", "Penghapusan"), ("E99", "karangan")])
    assert rows == [
        ["14 Des 2026 10:00:05 (UTC+07:00)", "sudo uninstall.sh", "Skrip dijalankan"],
        ["14 Des 2026 10:00:09 (UTC+07:00)", "rm -rf app", "Penghapusan"],
        ["14 Des 2026 10:01:00 (UTC+07:00)", "powershell -enc AAAA", "Alert A1 (jam munculnya alert)"],
    ]
    assert "masuk aplikasi" not in str(rows) and "triage" not in str(rows)


def test_an_alert_is_named_on_the_line_of_the_process_it_is_about():
    events = [event(1, "powershell -enc AAAA", 0, TargetProcessId="10")]
    finding = {**FINDING, "ngsiem": {"events": events}}
    members = [item(1, finding=finding), item(2)]
    rows = timeline(events, [("E1", "PowerShell dijalankan")], members)
    assert rows == [["14 Des 2026 10:00:00 (UTC+07:00)", "powershell -enc AAAA", "PowerShell dijalankan (alert A1, A2)"]]


def test_two_processes_with_the_same_command_are_not_passed_off_as_one():
    events = [event(1, "sh u.sh", 1, TargetProcessId="10"), event(2, "sh u.sh", 2, TargetProcessId="11")]
    rows = timeline(events, [("E1", "a"), ("E2", "b")])
    assert rows[0][1] == "sh u.sh (2 proses)"


def test_a_stale_read_is_said_out_loud():
    assert "per poll terakhir: 14 Des 2026 11:00" in build(refreshed=False)["notice"]


def test_empty_lists_from_the_model_are_named():
    doc = build({**NARRATIVE, "rekomendasi": [], "lessons_learned": []})
    assert MISSING in words(doc, "4.4") and MISSING in words(doc, "6")


def test_every_member_is_in_the_tables_even_beyond_the_model_limit():
    members = Incident([item(n) for n in range(12)])
    doc = build(members=members)
    assert len(tables(doc, "5")[0]["rows"]) == 12
    assert len(table(doc, "4.1.2", "Alert")["rows"]) == 12


def test_tokens_left_by_triage_are_named_in_words():
    member = item(1)
    member.record["payload"]["process"]["command_line"] = "mail <email-2>"
    doc = build(members=Incident([member]))
    assert "<email-" not in str(doc) and "mail [email disamarkan saat triage]" in words(doc, "4.1.2")


def test_an_alert_takes_the_time_of_its_process_when_the_telemetry_has_it():
    # The alert (10:01) came after the process it is about (10:00:09), which the model did not pick.
    events = [event(1, "sudo uninstall.sh", 5, TargetProcessId="10"), event(2, "powershell -enc AAAA", 9, TargetProcessId="11")]
    rows = timeline(events, [("E1", "Skrip dijalankan")])
    assert rows[1] == ["14 Des 2026 10:00:09 (UTC+07:00)", "powershell -enc AAAA", "Alert A1"]


def test_the_document_carries_what_the_list_shows():
    assert build()["meta"] == {"host": "FIN-1", "severity": "Critical", "priority": "P2", "alerts": 2}
