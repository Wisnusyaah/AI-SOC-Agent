"""VirusTotal (file report by hash). Tier 2: the free key allows few requests, so it is asked last."""

from __future__ import annotations

import time
from typing import Any, Optional

from .base import RateLimiter, Source, SourceResult, UnexpectedAnswer, clean_text, json_body

API = "https://www.virustotal.com/api/v3/files/"


def _day(timestamp: Any) -> Optional[str]:
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not timestamp:
        return None
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(int(timestamp)))
    except (OverflowError, OSError, ValueError):
        return None


class VirusTotal(Source):
    name = "VirusTotal"
    tier = 2

    def __init__(self, api_key: str = "", limiter: Optional[RateLimiter] = None, **kwargs: Any) -> None:
        super().__init__(api_key, **kwargs)
        self.limiter = limiter

    def _lookup(self, sha256: str, max_wait: float) -> SourceResult:
        if self.limiter is not None:
            self.limiter.acquire(max_wait=max_wait)  # RateLimitTimeout becomes "skipped: quota full"
        response = self.http.get(API + sha256, headers={"x-apikey": self.api_key}, timeout=self.timeout)
        link = f"https://www.virustotal.com/gui/file/{sha256}"
        if response.status_code == 404:
            return self._result("not_found", "not found", link=link)
        response.raise_for_status()
        data = json_body(response).get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
        if not isinstance(stats, dict) or not stats:
            raise UnexpectedAnswer()
        count = lambda key: stats.get(key) if isinstance(stats.get(key), int) else 0  # noqa: E731
        malicious, suspicious = count("malicious"), count("suspicious")
        total = sum(v for v in stats.values() if isinstance(v, int))
        details = {k: v for k, v in stats.items() if isinstance(v, int) and v}
        for field in ("type_description", "meaningful_name"):
            if attributes.get(field):
                details[field] = clean_text(attributes[field])
        if isinstance(attributes.get("reputation"), int):
            details["reputation"] = attributes["reputation"]
        for field, key in (("first_submission_date", "first_submission"), ("last_analysis_date", "last_analysis")):
            day = _day(attributes.get(field))
            if day:
                details[key] = day
        return self._result(
            "found" if malicious or suspicious else "clean",
            f"{malicious} malicious, {suspicious} suspicious of {total} engines", details, link,
        )
