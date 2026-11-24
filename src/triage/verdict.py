"""
The verdict contract: how the agent's final answer becomes a structured finding.

The agent must end its answer with one fenced JSON block:

    ```json
    {
      "verdict": "true_positive | suspicious | benign | false_positive | inconclusive",
      "confidence": "low | medium | high",
      "summary": "two or three sentences an analyst can read in ten seconds",
      "evidence": ["each fact the verdict rests on, as the tools showed it"],
      "recommendations": [{"kind": "investigate", "detail": "what a human should do next"}]
    }
    ```

Recommendations are text for an analyst. Nothing here is ever executed.
``parse_verdict`` takes the LAST such block, so reasoning text before it (which may itself quote JSON found in
an alert) cannot override the verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

VERDICTS = ("true_positive", "suspicious", "benign", "false_positive", "inconclusive")
CONFIDENCES = ("low", "medium", "high")
RECOMMENDATION_KINDS = (
    "investigate",   # look at something specific
    "monitor",       # watch, no action yet
    "escalate",      # hand to a higher tier or IR
    "contain",       # an analyst should consider isolating or blocking (the agent cannot)
    "close",         # nothing more to do
    "tune",          # adjust the detection or add an exclusion
    "other",
)

MAX_SUMMARY = 2000
MAX_EVIDENCE_ITEMS = 20
MAX_EVIDENCE_LEN = 500
MAX_RECOMMENDATIONS = 10
MAX_DETAIL = 1000

# What to tell the agent, appended to its instructions. Kept next to the parser so they cannot drift.
OUTPUT_INSTRUCTIONS = f"""\
End your answer with exactly one fenced JSON block, and nothing after it:

```json
{{
  "verdict": one of {list(VERDICTS)},
  "confidence": one of {list(CONFIDENCES)},
  "summary": "2-3 sentences for an analyst",
  "evidence": ["facts the verdict rests on, as the tools showed them"],
  "recommendations": [{{"kind": one of {list(RECOMMENDATION_KINDS)}, "detail": "what a human should do next"}}]
}}
```
Use "inconclusive" when the data is not enough, never guess. Recommendations are advice for a human: you cannot run
any response action."""


class VerdictError(ValueError):
    """The answer has no usable verdict. The message is safe to show the model so it can fix it."""


@dataclass
class Verdict:
    verdict: str
    confidence: str
    summary: str
    evidence: List[str] = field(default_factory=list)
    recommendations: List[Dict[str, str]] = field(default_factory=list)

    def finding_fields(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "confidence": self.confidence,
            "summary": self.summary,
            "evidence": self.evidence,
        }


_FENCE_OPEN = re.compile(r"```(?:json|JSON)?[ \t]*\r?\n?")
_JSON_START = re.compile(r"\S")


def _decode_at(decoder: json.JSONDecoder, text: str, index: int):
    """Decode one JSON value starting at the first non-space character from ``index``."""
    match = _JSON_START.search(text, index)
    if match is None:
        raise json.JSONDecodeError("Expecting value", text, len(text))
    return decoder.raw_decode(text, match.start())


def _extract(text: str) -> Any:
    """The verdict object in ``text``: the LAST JSON value that follows a code fence.

    Decoding with a real JSON parser (not a regex up to the next fence) matters: the evidence strings
    quote attacker-controlled text such as command lines, and those may contain backticks or fences. Text
    inside an object that already decoded is skipped, so a quoted fake verdict cannot win either.
    Without any fence, the last object containing a "verdict" key is used.
    """
    decoder = json.JSONDecoder()
    fenced: List[Any] = []
    last_error: Optional[json.JSONDecodeError] = None
    resume = 0
    for match in _FENCE_OPEN.finditer(text):
        if match.start() < resume:
            continue  # inside an object we already decoded
        try:
            value, end = _decode_at(decoder, text, match.end())
        except json.JSONDecodeError as exc:
            last_error = exc
            continue
        fenced.append(value)
        resume = end
    if fenced:
        return fenced[-1]

    bare: List[Dict[str, Any]] = []
    resume = 0
    for index, char in enumerate(text):
        if char != "{" or index < resume:
            continue
        try:
            value, end = decoder.raw_decode(text, index)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "verdict" in value:
            bare.append(value)
            resume = end
    if bare:
        return bare[-1]

    if last_error is not None:
        raise VerdictError(
            f"The JSON block is not valid JSON ({last_error.msg} at position {last_error.pos})."
        ) from None
    raise VerdictError("No JSON verdict block found. End the answer with the fenced ```json block.")


def parse_verdict(text: str) -> Verdict:
    """Extract and validate the verdict from the agent's final answer. Raises VerdictError."""
    data = _extract(text or "")
    if not isinstance(data, dict):
        raise VerdictError("The JSON block must be an object.")

    verdict = str(data.get("verdict", "")).strip().lower()
    if verdict not in VERDICTS:
        raise VerdictError(f'"verdict" must be one of {list(VERDICTS)}, got {data.get("verdict")!r}.')
    confidence = str(data.get("confidence", "")).strip().lower()
    if confidence not in CONFIDENCES:
        raise VerdictError(f'"confidence" must be one of {list(CONFIDENCES)}, got {data.get("confidence")!r}.')
    summary = data.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise VerdictError('"summary" must be a non-empty string.')

    evidence_raw = data.get("evidence", [])
    if not isinstance(evidence_raw, list) or not all(isinstance(item, (str, int, float)) for item in evidence_raw):
        raise VerdictError('"evidence" must be a list of strings.')
    evidence = [str(item).strip()[:MAX_EVIDENCE_LEN] for item in evidence_raw if str(item).strip()]

    recs_raw = data.get("recommendations", [])
    if not isinstance(recs_raw, list):
        raise VerdictError('"recommendations" must be a list of {"kind", "detail"} objects.')
    recommendations: List[Dict[str, str]] = []
    for item in recs_raw[:MAX_RECOMMENDATIONS]:
        if not isinstance(item, dict) or not str(item.get("detail", "")).strip():
            raise VerdictError('Each recommendation needs a non-empty "detail".')
        kind = str(item.get("kind", "other")).strip().lower()
        recommendations.append(
            {"kind": kind if kind in RECOMMENDATION_KINDS else "other", "detail": str(item["detail"]).strip()[:MAX_DETAIL]}
        )

    return Verdict(
        verdict=verdict,
        confidence=confidence,
        summary=summary.strip()[:MAX_SUMMARY],
        evidence=evidence[:MAX_EVIDENCE_ITEMS],
        recommendations=recommendations,
    )
