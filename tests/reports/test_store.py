"""Saved reports: the document is kept as it is shown, and a correction replaces only the text."""

import copy
import json

import pytest

from src.db.engine import get_engine
from src.reports.store import MAX_DOCUMENT_BYTES, ReportStore, validate_document

DOC = {
    "title": "Laporan Insiden: PowerShell mencurigakan",
    "notice": None,
    "meta": {"host": "FIN-1", "severity": "High", "priority": "P2", "alerts": 3},
    "sections": [{"number": "1", "title": "Deskripsi Kejadian", "blocks": [
        {"type": "text", "text": "Cerita."},
        {"type": "list", "items": ["a", "b"]},
        {"type": "table", "head": ["x", "y"], "rows": [["1", "2"]], "widths": ["30%", "70%"]},
    ]}],
}


def store():
    return ReportStore(get_engine())


def test_a_saved_report_comes_back_whole():
    saved = store()
    report_id = saved.save(DOC, "cid:ind:a/1", "admin")
    found = saved.get(report_id)
    assert found["document"] == DOC
    assert (found["id"], found["detection_id"], found["created_by"]) == (report_id, "cid:ind:a/1", "admin")
    assert saved.get("nope") is None


def test_the_list_is_newest_first_and_has_no_body():
    saved = store()
    first = saved.save(DOC, "a", "admin")
    second = saved.save({**DOC, "title": "Kedua"}, "b", "admin")
    rows = saved.list()
    assert [r["id"] for r in rows] == [second, first]
    assert set(rows[0]) == {"id", "title", "detection_id", "host", "severity", "priority", "alert_count",
                            "created_at", "updated_at"}
    assert (rows[0]["title"], rows[0]["host"], rows[0]["alert_count"]) == ("Kedua", "FIN-1", 3)


def test_a_correction_replaces_the_text_and_nothing_else():
    saved = store()
    report_id = saved.save(DOC, "a", "admin")
    edited = copy.deepcopy(DOC)
    edited["title"] = "Judul baru"
    edited["sections"][0]["blocks"][0]["text"] = "Cerita yang dikoreksi."
    edited["meta"]["priority"] = "P1"  # not part of what a correction can change
    assert saved.update(report_id, edited) is True
    found = saved.get(report_id)
    assert found["document"]["sections"][0]["blocks"][0]["text"] == "Cerita yang dikoreksi."
    assert found["updated_at"] >= found["created_at"]
    row = saved.list()[0]
    assert (row["title"], row["host"], row["priority"]) == ("Judul baru", "FIN-1", "P2")
    assert saved.update("nope", DOC) is False


def _bad_documents():
    unknown = copy.deepcopy(DOC)
    unknown["sections"][0]["blocks"].append({"type": "image", "src": "x"})
    row = copy.deepcopy(DOC)
    row["sections"][0]["blocks"][2]["rows"] = [["1", 2]]
    number = {**DOC, "title": 5}
    huge = copy.deepcopy(DOC)
    huge["sections"][0]["blocks"][0]["text"] = "x" * (MAX_DOCUMENT_BYTES + 1)
    return [None, {}, unknown, row, number, huge]


@pytest.mark.parametrize("bad", _bad_documents(), ids=["none", "empty", "unknown-block", "cell", "title", "huge"])
def test_a_malformed_document_is_refused_and_nothing_changes(bad):
    saved = store()
    report_id = saved.save(DOC, "a", "admin")
    with pytest.raises(ValueError):
        validate_document(bad)
    with pytest.raises(ValueError):
        saved.update(report_id, bad)
    assert saved.get(report_id)["document"] == DOC


def test_a_valid_document_passes_unchanged():
    assert validate_document(DOC) is DOC and json.dumps(DOC)


def test_delete():
    saved = store()
    keep, drop = saved.save(DOC, "a", "admin"), saved.save(DOC, "b", "admin")
    assert saved.delete(drop) is True and saved.delete(drop) is False
    assert saved.get(drop) is None and saved.get(keep) is not None
