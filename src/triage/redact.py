"""
What the model may see: no analyst decisions, no e-mail addresses.

A ``Redactor`` is made per triage job and filters the prompt and every tool result before the model gets
them.

* Blind: the Falcon alert carries what a human analyst already did with it (status, resolution, comments,
  assignee, tags, timing). A model that reads those copies the decision instead of judging the evidence.
  They are removed from alert-like objects only (``falcon_alert``, the items of ``detections``,
  ``detection``). ``device.status`` (for example ``contained``) is host state the model needs and stays.
* E-mail addresses leave the machine when the model provider is remote. Each distinct address becomes
  ``<email-N>``, numbered by first appearance within the job, so one address keeps one token.
"""

from __future__ import annotations

import re
from typing import Any, Dict

# Checked against a real closed alert: Falcon carries the analyst's note twice, as ``comments`` (a list) and as
# ``comment`` (a string). A list that misses one of them lets the note through.
ANALYST_DECISION_KEYS = frozenset({
    "status", "resolution", "comments", "comment", "assigned_to_name", "assigned_to_uid", "assigned_to_uuid",
    "tags", "seconds_to_resolved", "seconds_to_triaged", "updated_timestamp",
})

# Unicode-aware (josé.garcía@bücher.de), and the URL-encoded form (bob%40corp.com) that shows up in command
# lines and URLs. The lookbehind makes the engine start only at the start of a word, so a long run of word
# characters with no "@" is scanned once, not once per position.
_EMAIL = re.compile(
    r"(?<![\w.+\-%])(?:[\w.+\-]|%(?!40))+(?:@|%40)[\w\-]+(?:\.[\w\-]+)*\.[^\W\d_]{2,}",
    re.IGNORECASE,
)


class Redactor:
    def __init__(self, hide_analyst_decisions: bool = True, mask_emails: bool = True) -> None:
        self._hide = hide_analyst_decisions
        self._mask = mask_emails
        self._tokens: Dict[str, int] = {}
        self._originals: Dict[str, str] = {}  # token -> the address as first written
        self._hidden = 0

    @property
    def blind(self) -> bool:
        return self._hide

    def text(self, value: str) -> str:
        if not self._mask or not value:
            return value
        return _EMAIL.sub(self._token, value)

    def tool_result(self, data: Any) -> Any:
        """A filtered copy of a tool result. The input is never changed."""
        return self._walk(data, "")

    def restore(self, value: str) -> str:
        """Put the addresses back into text the model wrote about them. Unknown tokens stay as they are."""
        return re.sub(r"<email-\d+>", lambda match: self._originals.get(match.group(0), match.group(0)), value)

    def report(self) -> Dict[str, Any]:
        # "masking" says whether it was on: zero masked addresses with masking off is not the same as zero found.
        return {"emails_masked": len(self._tokens), "fields_hidden": self._hidden, "masking": self._mask}

    # -- internals -------------------------------------------------------------
    def _token(self, match: "re.Match[str]") -> str:
        key = match.group(0).lower().replace("%40", "@")  # bob@x.com and bob%40x.com are one address
        number = self._tokens.setdefault(key, len(self._tokens) + 1)
        token = f"<email-{number}>"
        self._originals.setdefault(token, match.group(0))
        return token

    def _strip(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        kept = {k: v for k, v in alert.items() if k not in ANALYST_DECISION_KEYS}
        self._hidden += len(alert) - len(kept)
        return kept

    def _walk(self, node: Any, parent_key: str) -> Any:
        if isinstance(node, str):
            return self.text(node)
        if isinstance(node, list):
            alert_items = self._hide and parent_key == "detections"
            return [
                self._walk(self._strip(item) if alert_items and isinstance(item, dict) else item, parent_key)
                for item in node
            ]
        if isinstance(node, dict):
            return {key: self._walk(self._alert_level(key, value), key) for key, value in node.items()}
        return node

    def _alert_level(self, key: str, value: Any) -> Any:
        if self._hide and key in ("falcon_alert", "detection") and isinstance(value, dict):
            return self._strip(value)
        return value
