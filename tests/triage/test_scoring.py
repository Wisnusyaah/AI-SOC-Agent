"""The percentage is computed by code from quotes that really are in the data the model received."""

import json
from pathlib import Path

import pytest

from src.triage.scoring import quote_found, score
from src.triage.skills import Check, Skill, load_skills, select_skill

REPO = Path(__file__).resolve().parents[2]

SKILL = Skill(
    name="t", match={}, context="", digest="abc",
    checks=(
        Check("aktor", True, "Siapa?"), Check("aksi", True, "Apa?"), Check("izin", True, "Diizinkan?"),
        Check("terkait", False, "Alert lain?"), Check("reputasi", False, "Hash?"),
    ),
)
DATA = json.dumps({"detection": {
    "user": "root", "pid": 49632, "cmdline": "sudo /usr/local/dlpvendor/agent/bin/uninstall.sh",
    "prevalence": "common", "note": "Falcon hanya mendeteksi",
}, "count": 3})
SEEN = [DATA]


def answer(check_id, quote="user: root", status="answered"):
    return {"id": check_id, "status": status, "answer": "jawaban", "quote": quote}


def run(answers, verdict="suspicious", extra=(), seen=SEEN):
    return score(verdict, answers, list(extra), SKILL, seen)


def status_of(result):
    return {c["id"]: c["status"] for c in result.checks}


@pytest.mark.parametrize("quote", [
    "root", "user: root", "user : root", '"user": "root"', "  SUDO   /usr/local/dlpvendor/agent/bin/UNINSTALL.sh ",
    "dlpvendor/agent", "count: 3", "49632", "detection.user: root",
])
def test_a_quote_from_the_data_counts_whatever_its_case_spacing_or_json_quotes(quote):
    assert quote_found(quote, SEEN)


def test_dotted_nested_leaf_quotes_from_fleet_and_alert_verify_without_spanning_leaves():
    fleet = json.dumps({
        "window_days": 7,
        "same_hash": {"unique_hosts": 1, "total_alerts": 2, "scope": "isolated_to_this_host"},
        "same_host_2h_alerts": 2,
    })
    assert quote_found("same_hash.unique_hosts: 1", [fleet])
    assert quote_found("same_hash unique_hosts: 1", [fleet])
    assert quote_found("unique_hosts: 1", [fleet])
    assert quote_found("same_hash.scope: isolated_to_this_host", [fleet])
    assert not quote_found("same_hash.unique_hosts: 2", [fleet])
    assert not quote_found("1 2", [fleet])


@pytest.mark.parametrize("quote", [
    "pengguna root menjalankan uninstall",   # reworded
    "sudo rm -rf /",                          # invented
    "root 49632",                             # spans two values
    "ro",                                     # too short
    "", "   ",
])
def test_an_invented_reworded_spanning_or_tiny_quote_does_not_count(quote):
    assert not quote_found(quote, SEEN)


def test_a_result_that_is_not_json_is_still_searched():
    assert quote_found("plain words", ["some plain words here"])


def test_a_command_line_with_quotes_and_backslashes_can_be_quoted():
    data = json.dumps({"cmdline": '"C:\\Windows\\Temp\\bundle.exe" -q -burn.elevated'})
    assert quote_found('"C:\\Windows\\Temp\\bundle.exe" -q', [data])


def test_unknown_status_never_counts_even_with_a_real_quote():
    result = run([answer("aktor", status="unknown")])
    assert status_of(result)["aktor"] == "unknown" and result.answered == 0


def test_missing_checks_are_unknown_extra_ids_are_ignored_and_the_first_answer_wins():
    result = run([answer("aktor"), answer("aktor", quote="invented text"), answer("bukan_cek")])
    assert [c["id"] for c in result.checks] == ["aktor", "aksi", "izin", "terkait", "reputasi"]
    assert status_of(result) == {"aktor": "counted", "aksi": "unknown", "izin": "unknown", "terkait": "unknown", "reputasi": "unknown"}
    assert result.checks[0]["question"] == "Siapa?" and result.checks[0]["mandatory"] is True


def test_an_unfound_quote_is_unverified_and_not_counted():
    result = run([answer("aktor", quote="this was never in the data")])
    assert status_of(result)["aktor"] == "unverified" and result.answered == 0


@pytest.mark.parametrize("counted, percent, label", [(5, 100, "high"), (4, 80, "high"), (3, 60, "medium"), (2, 40, "low"), (0, 0, "low")])
def test_percent_is_counted_over_the_skill_checks(counted, percent, label):
    ids = ["aktor", "aksi", "izin", "terkait", "reputasi"][:counted]
    result = run([answer(i) for i in ids])
    assert (result.answered, result.total, result.percent, result.confidence) == (counted, 5, percent, label)


@pytest.mark.parametrize("said, becomes", [
    ("true_positive", "suspicious"), ("benign", "suspicious"), ("false_positive", "inconclusive"),
])
def test_a_missing_mandatory_check_downgrades_a_definitive_verdict(said, becomes):
    result = run([answer("aktor"), answer("aksi"), answer("terkait"), answer("reputasi")], verdict=said)
    assert (result.verdict, result.model_verdict) == (becomes, said)
    assert result.note == f"Cek wajib belum ada buktinya: izin. Verdict model {said} diturunkan menjadi {becomes}."


@pytest.mark.parametrize("said", ["suspicious", "inconclusive"])
def test_an_unsure_verdict_is_never_changed(said):
    result = run([], verdict=said)
    assert result.verdict == said and result.note is None


def test_all_mandatory_checks_counted_keeps_the_verdict():
    result = run([answer("aktor"), answer("aksi"), answer("izin")], verdict="benign")
    assert result.verdict == "benign" and result.note is None and result.percent == 60


def test_default_false_positive_is_not_downgraded_for_missing_org_authorization():
    skills = load_skills(REPO / "agent")
    default = select_skill(skills, {"name": "Unmatched detection"})
    seen = [json.dumps({"user_name": "buildsvc", "cmdline": "build-tool --output artifact.bin"})]
    answers = [answer("aktor", "user_name: buildsvc"), answer("aksi", "cmdline: build-tool --output artifact.bin")]

    result = score("false_positive", answers, [], default, seen)

    assert result.verdict == "false_positive"
    assert "izin" not in status_of(result)
    assert status_of(result)["dampak"] == "unknown"
    assert result.confidence == "low"


def test_the_note_names_every_missing_mandatory_check():
    assert "aksi, izin" in run([answer("aktor")], verdict="benign").note


def test_extra_findings_are_marked_verified_or_not():
    result = run([], extra=[{"finding": "ada", "quote": "prevalence: common"}, {"finding": "karang", "quote": "nope nope"}])
    assert [(f["finding"], f["verified"]) for f in result.extra_findings] == [("ada", True), ("karang", False)]


def test_without_any_data_nothing_counts():
    assert run([answer("aktor")], seen=[]).answered == 0
