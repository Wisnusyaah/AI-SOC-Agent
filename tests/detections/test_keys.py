"""Dedupe key and severity rank."""

import pytest

from src.detections.keys import dedupe_key, severity_rank


def base():
    return {
        "endpoint_id": "dev-001",
        "description": "Suspicious PowerShell - [Execution / PowerShell]",
        "file_hash": "ABC123",
        "process": {"pid": 1, "name": "powershell.exe", "command_line": "powershell.exe -enc AAAA", "user": "jdoe"},
    }


def test_the_key_ignores_pid_and_cosmetic_differences():
    other = base()
    other["process"] = {**other["process"], "pid": 99999, "command_line": "  PowerShell.exe   -ENC AAAA "}
    other["file_hash"] = "abc123"
    assert dedupe_key(base()) == dedupe_key(other)


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(endpoint_id="dev-002"),
        lambda d: d.update(description="Something else"),
        lambda d: d.update(file_hash="zzz"),
        lambda d: d["process"].update(command_line="powershell.exe -enc BBBB"),
        lambda d: d["process"].update(name="cmd.exe"),
        lambda d: d["process"].update(user="other"),
    ],
)
def test_a_real_difference_changes_the_key(change):
    changed = base()
    change(changed)
    assert dedupe_key(base()) != dedupe_key(changed)


def test_a_detection_without_a_process_still_has_a_key():
    bare = {"endpoint_id": "dev-001", "description": "x"}
    assert len(dedupe_key(bare)) == 64
    assert dedupe_key(bare) == dedupe_key({**bare, "process": None})


@pytest.mark.parametrize(
    "value, rank",
    [("Critical", 4), ("high", 3), ("MEDIUM", 2), ("Low", 1), ("Informational", 0),
     (95, 4), ("80", 3), (45, 2), (25, 1), (5, 0), (None, 0), ("weird", 0)],
)
def test_severity_rank(value, rank):
    assert severity_rank(value) == rank
