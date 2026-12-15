"""Made-up detections and findings, to look at the Detection and Triage pages without Falcon or a model.

    python scripts/seed_demo.py <new-sqlite-file>
    set DATABASE_URL=sqlite:///<that file>, then start the app

It only ever creates a new file: an existing path is refused, so a real store cannot be touched.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.db.engine import get_engine, reset_engine  # noqa: E402
from src.detections.store import DetectionStore  # noqa: E402
from src.triage.queue import JobQueue  # noqa: E402

DAY = 24 * 60  # minutes
LONG_COMMAND = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + "QQBCAEMARABFAEYA" * 28


def _alert(number, host, severity, description, command, minutes, status="new", resolution=None, user="finance.ops"):
    created = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    return {
        "id": f"ldt:demo-aid:{number}", "endpoint_id": f"demo-aid-{host}", "hostname": host,
        "created_at": created.isoformat(), "detection_type": "suspicious_activity", "severity": severity,
        "description": description, "file_hash": f"{number:064x}", "status": status, "resolution": resolution,
        "process": {"pid": number, "name": "powershell.exe", "command_line": command, "user": user},
    }


def _check(check_id, status, mandatory, question, answer="", quote=""):
    return {"id": check_id, "status": status, "mandatory": mandatory, "question": question,
            "answer": answer, "quote": quote}


def _finding(verdict, summary, counted, blind=True, **extra):
    checks = [
        _check("aktor", "counted" if counted > 0 else "unknown", True, "Siapa user dan proses induknya?",
               "User finance.ops, induk EXCEL.EXE.", "parent: EXCEL.EXE"),
        _check("aksi", "counted" if counted > 1 else "unknown", True, "Apa yang dijalankan?",
               "PowerShell dengan perintah ter-encode.", "-EncodedCommand"),
        _check("izin", "counted" if counted > 4 else "unknown", True, "Adakah bukti aktivitas ini diizinkan?",
               "Tidak ada tiket atau catatan."),
        _check("terkait", "counted" if counted > 2 else "unknown", False, "Adakah alert lain di host ini?",
               "Dua alert serupa hari ini.", "count: 2"),
        _check("reputasi", "counted" if counted > 3 else "unverified", False, "Apa kata prevalence atau hash?",
               "Hash jarang terlihat.", "prevalence: low"),
    ]
    answered = sum(1 for check in checks if check["status"] == "counted")
    return {
        "verdict": verdict, "confidence": "high" if answered > 3 else "medium", "summary": summary,
        "tool_trace": [{"name": "get_detection_details", "arguments": "detection_id: ldt:demo-aid"},
                       {"name": "get_endpoint_summary", "arguments": "endpoint_id: demo-aid"}],
        "provider": "demo", "model": "demo-model", "usage": {"total_tokens": 8214}, "answer": summary,
        "duration_seconds": 42.0, "blind": blind, "redaction": {"emails_masked": 2},
        "assessment": {"what_happened": summary,
                       "rule_fit": {"status": "matches", "reason": "Perintah sesuai dengan pemicu rule."},
                       "authorization": "Belum ada bukti diizinkan.",
                       "impact": "Belum terlihat dampak pada data.", "unknowns": ["Sumber file Excel"]},
        "checks": checks, "extra_findings": [], "checks_answered": answered, "checks_total": len(checks),
        "skill": "default", "skill_hash": "3f9a21c4", **extra,
    }


def _fill(store: DetectionStore, queue: JobQueue) -> None:
    triaged = [
        _alert(1001, "WIN-FIN-047", "High", "PowerShell menjalankan perintah ter-encode", LONG_COMMAND, 20),
        _alert(1002, "WIN-IT-012", "Critical", "Akses memori LSASS oleh proses tak dikenal", "rundll32.exe dump", 32),
        _alert(1003, "WIN-FIN-021", "Medium", "Penghapusan file terpantau DLP", "cmd.exe /c del report.xlsx", 2 * DAY,
               status="closed", resolution="false_positive"),
        _alert(1004, "WIN-OPS-008", "Medium", "Tool remote access dijalankan user", "remote.exe --connect", 3 * DAY),
        _alert(1005, "MAC-DSN-002", "Low", "Installer tidak bertanda tangan", "installer -pkg tool.pkg", 3 * DAY,
               status="closed", resolution="true_positive"),
        _alert(1006, "WIN-IT-004", "Low", "Skrip admin dari share jaringan", "inventory.ps1", 5 * DAY, status="closed",
               resolution="false_positive"),
        _alert(1007, "WIN-OPS-017", "Medium", "Koneksi keluar ke domain baru", "curl.exe https://example.test", 360),
    ]
    triaged[0].update(parent={"name": "EXCEL.EXE"}, grandparent={"name": "explorer.exe"})
    repeat = {**triaged[0], "id": "ldt:demo-aid:1101"}
    store.ingest(triaged + [repeat])
    queue.enqueue_new()
    jobs = {job["detection_id"]: job["job_id"] for job in queue.claim("seed", limit=20)}

    def done(number, finding, recommendations=()):
        queue.complete(jobs[f"ldt:demo-aid:{number}"], "seed", finding, list(recommendations))

    done(1001, _finding(
        "suspicious", "Perintah ter-encode dijalankan dari Excel. Belum ada bukti aktivitas ini diizinkan.", 3,
        model_verdict="true_positive", verdict_note='Diturunkan dari True positive: cek wajib "izin" belum terbukti.',
        extra_findings=[{"finding": "Proses induk dibuka dari lampiran e-mail.", "verified": True,
                         "quote": "path: Outlook\\Temp\\laporan.xlsm"}],
        intel=[{"sha256": f"{1001:064x}", "role": "process powershell.exe",
                "results": [{"source": "VirusTotal", "status": "clean", "summary": "0 malicious of 70 engines"},
                            {"source": "MalwareBazaar", "status": "not_found", "summary": "not in the database"}]}]),
        [{"kind": "escalate", "detail": "Teruskan ke L2: rantai Excel lalu PowerShell."},
         {"kind": "contain", "detail": "Putuskan di Falcon setelah konfirmasi user."},
         {"kind": "investigate", "detail": "Decode perintah dan cek koneksi keluar."}])
    done(1002, _finding("true_positive", "Proses tak dikenal membaca memori LSASS.", 5),
         [{"kind": "escalate", "detail": "Eskalasi sekarang."}])
    done(1003, _finding("benign", "Penghapusan rutin oleh pemilik file.", 5))
    done(1004, _finding("inconclusive", "Data tidak cukup untuk menilai.", 2, blind=False,
                        redaction={"masking": False, "blocked_tools": ["save_case_runbook"]}))
    done(1005, _finding("false_positive", "Installer internal tim desain.", 4))
    # A finding from before the checks existed.
    done(1006, {"verdict": "benign", "confidence": "medium", "summary": "Skrip inventaris rutin dijalankan akun admin.",
                "evidence": ["Dijalankan dari share IT", "Pola sama pada tiga host lain"], "tool_trace": [],
                "provider": "demo", "model": "demo-model", "usage": {}, "answer": "...", "duration_seconds": 3.0,
                "blind": True},
         [{"kind": "close", "detail": "Tidak perlu tindakan lanjut."}])
    queue.fail(jobs["ldt:demo-aid:1007"], "seed", "Model tidak menjawab dalam 180 detik", retry=False)

    store.ingest([_alert(1008, "WIN-LGL-009", "High", "Proses anak mencurigakan dari Office", "winword child", 9)])
    queue.enqueue_new()  # waits for a worker
    store.ingest([_alert(1009, "WIN-HR-003", "High", "Eksekusi dari folder Temp", "temp.exe", 4)])  # not queued yet


def seed(path) -> None:
    """Create ``path`` as a new SQLite store full of demo data."""
    path = Path(path)
    if path.exists():
        raise FileExistsError(f"{path} exists; the demo data only goes into a new file")
    engine = get_engine(f"sqlite:///{path.resolve().as_posix()}")
    try:
        _fill(DetectionStore(engine), JobQueue(engine))
    finally:
        reset_engine()


def main(argv) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    seed(argv[0])
    print(f"Demo data written to {Path(argv[0]).resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
