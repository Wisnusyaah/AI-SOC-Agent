"""Comparing the agent's verdict with what the analyst decided."""

import pytest

from src.triage.agreement import agreement, analyst_label


@pytest.mark.parametrize("status, resolution, label", [
    ("closed", "false_positive", "benign"),
    ("closed", "true_positive", "malicious"),
    ("closed", None, None),          # closed without saying why
    ("closed", "ignored", None),     # a resolution that says nothing about malice
    ("new", "false_positive", None), # not closed: the analyst has not decided
    ("in_progress", "true_positive", None),
    (None, None, None),
])
def test_analyst_label(status, resolution, label):
    assert analyst_label(status, resolution) == label


@pytest.mark.parametrize("verdict, label, expected", [
    ("benign", "benign", "agree"),
    ("false_positive", "benign", "agree"),
    ("true_positive", "malicious", "agree"),
    ("suspicious", "malicious", None),   # "suspicious" means not known yet: nothing to compare
    ("suspicious", "benign", None),
    ("true_positive", "benign", "differs"),
    ("benign", "malicious", "differs"),
    ("false_positive", "malicious", "differs"),
    ("inconclusive", "benign", None),    # the agent did not commit
    ("inconclusive", "malicious", None),
    ("benign", None, None),              # no analyst outcome to compare with
    ("suspicious", None, None),
])
def test_agreement(verdict, label, expected):
    assert agreement(verdict, label) == expected
