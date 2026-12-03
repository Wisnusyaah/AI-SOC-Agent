"""ThreatFox (abuse.ch): is this hash listed as an indicator of a malware family? Free, tier 1."""

from __future__ import annotations

from .base import Source, SourceResult, UnexpectedAnswer, clean_text, json_body

API = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFox(Source):
    name = "ThreatFox"

    def _lookup(self, sha256: str, max_wait: float) -> SourceResult:
        response = self.http.post(
            API, json={"query": "search_ioc", "search_term": sha256, "exact_match": True},
            headers={"Auth-Key": self.api_key}, timeout=self.timeout,
        )
        response.raise_for_status()
        body = json_body(response)
        status = body.get("query_status")
        if status == "no_result":
            return self._result("not_found", "not found")
        if status != "ok":  # unknown_auth_key, illegal_search_term, ...
            return self._result("error", f"query_status {clean_text(status, 40)}")
        entries = body.get("data")
        if not isinstance(entries, list):
            raise UnexpectedAnswer()
        mine = [e for e in entries if isinstance(e, dict) and str(e.get("ioc", "")).lower() == sha256.lower()]
        if not mine:
            return self._result("not_found", "not found")

        def confidence(entry) -> int:
            value = entry.get("confidence_level")
            return value if isinstance(value, int) else 0

        best = max(mine, key=confidence)
        family = clean_text(best.get("malware_printable")) or "unknown malware"
        summary = f"{family} ({clean_text(best.get('threat_type')) or '?'}), confidence {confidence(best)}%"
        if best.get("is_compromised"):
            summary += "; compromised legitimate site"
        link = f"https://threatfox.abuse.ch/ioc/{clean_text(best.get('id'), 20)}/" if best.get("id") else ""
        return self._result("found", summary, {"first_seen": clean_text(best.get("first_seen")), "entries": len(mine)}, link)
