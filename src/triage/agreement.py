"""
Does the agent's verdict agree with what the analyst decided?

Only meaningful when the model could not see the analyst's decision (a blind finding). The comparison is
deliberately coarse: it asks whether both sides think the alert is harmless or not.
"""

from __future__ import annotations

from typing import Optional

_ANALYST_SIDE = {"false_positive": "benign", "true_positive": "malicious"}
# "suspicious" and "inconclusive" mean the agent does not know yet, so there is nothing to compare.
_VERDICT_SIDE = {
    "benign": "benign",
    "false_positive": "benign",
    "true_positive": "malicious",
}


def analyst_label(status: Optional[str], resolution: Optional[str]) -> Optional[str]:
    """The analyst's outcome as "benign" or "malicious", or None when the alert is not closed with a clear one."""
    if (status or "").lower() != "closed":
        return None
    return _ANALYST_SIDE.get((resolution or "").lower())


def agreement(verdict: str, label: Optional[str]) -> Optional[str]:
    """"agree" or "differs", or None when there is nothing to compare (no analyst label, or an unsure verdict)."""
    side = _VERDICT_SIDE.get(verdict)
    if label is None or side is None:
        return None
    return "agree" if side == label else "differs"
