"""
What every intel source shares: the result type, text cleaning, the rate limiter and ``Source.check``.

Only a file hash is ever sent to a source. Text that comes back (file names, signatures, tags) is written by
other people, so it is cleaned before it can reach a prompt, and an error never carries more than a status code
or an exception class name: no URL, no header, so no key.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Optional

import requests

STATUSES = ("found", "clean", "not_found", "skipped", "error")
TEXT_LIMIT = 80
MAX_RETRY_AFTER = 60.0

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_SPACES = re.compile(r"\s+")


def clean_text(value: object, limit: int = TEXT_LIMIT) -> str:
    """One line of plain text: no control characters, no angle brackets, at most ``limit`` characters."""
    text = _CONTROL.sub(" ", "" if value is None else str(value))
    text = text.replace("<", "(").replace(">", ")")
    return _SPACES.sub(" ", text).strip()[:limit]


@dataclass(frozen=True)
class SourceResult:
    source: str
    status: str
    summary: str
    data: Dict[str, Any] = field(default_factory=dict)
    link: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "status": self.status, "summary": self.summary,
                "data": dict(self.data), "link": self.link}

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "SourceResult":
        return cls(raw["source"], raw["status"], raw["summary"], dict(raw.get("data") or {}), raw.get("link") or "")


class UnexpectedAnswer(Exception):
    """The source answered, but not in the shape its documentation promises."""


def json_body(response: Any) -> Dict[str, Any]:
    """The JSON object of a response, or UnexpectedAnswer."""
    try:
        body = response.json()
    except ValueError:
        raise UnexpectedAnswer() from None
    if not isinstance(body, dict):
        raise UnexpectedAnswer()
    return body


class RateLimitTimeout(Exception):
    """The wait for a free slot would be longer than the caller allows."""


class RateLimiter:
    """Sliding window: at most ``limit`` calls per ``period`` seconds; ``acquire`` waits when it is full."""

    def __init__(self, limit: int, period: float = 60.0, clock=time.monotonic, sleep=time.sleep) -> None:
        self.limit, self.period = limit, period
        self._clock, self._sleep = clock, sleep
        self._calls: Deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self, max_wait: Optional[float] = None) -> None:
        deadline = None if max_wait is None else self._clock() + max_wait
        while True:
            with self._lock:
                now = self._clock()
                while self._calls and now - self._calls[0] >= self.period:
                    self._calls.popleft()
                if len(self._calls) < self.limit:
                    self._calls.append(now)
                    return
                wait = self._calls[0] + self.period - now
            if deadline is not None and now + wait > deadline:
                raise RateLimitTimeout()
            self._sleep(wait + 0.05)


def _retry_after(response: Any) -> Optional[float]:
    """Seconds the server asked us to wait after a 429, or None when it did not say or it is too long.

    A daily-quota 429 usually has no header: guessing a wait would slow every job for the rest of the day.
    """
    header = str(getattr(response, "headers", {}).get("Retry-After", "")) if response is not None else ""
    if not header.isdigit():
        return None
    seconds = float(header)
    return seconds if seconds <= MAX_RETRY_AFTER else None


class Source:
    """One intel source. Subclasses set ``name`` and ``tier`` and implement ``_lookup``."""

    name = ""
    tier = 1  # 2 = slow or tightly limited: asked only when no tier 1 source found the hash

    def __init__(self, api_key: str = "", http: Any = requests, sleep=time.sleep, timeout: float = 15.0) -> None:
        self.api_key = (api_key or "").strip()
        self.http = http
        self._sleep = sleep
        self.timeout = timeout

    def _result(self, status: str, summary: str, data: Optional[Dict[str, Any]] = None, link: str = "") -> SourceResult:
        return SourceResult(self.name, status, summary, data or {}, link)

    def check(self, sha256: str, max_wait: float = 20.0) -> SourceResult:
        """Look the hash up. Never raises: whatever goes wrong is a result."""
        if not self.api_key:
            return self._result("skipped", "API key not set")
        for attempt in (1, 2):
            try:
                return self._lookup(sha256, max_wait)
            except RateLimitTimeout:
                return self._result("skipped", "quota full")
            except UnexpectedAnswer:
                return self._result("error", "unexpected answer")
            except requests.HTTPError as exc:
                code = getattr(exc.response, "status_code", None)
                if code == 429:
                    wait = _retry_after(exc.response)
                    if attempt == 1 and wait is not None and wait <= max_wait:
                        self._sleep(int(wait) if float(wait).is_integer() else wait)
                        continue
                    return self._result("error", "rate limit")
                return self._result("error", f"HTTP {code}" if code else "HTTP error")
            except Exception as exc:  # noqa: BLE001 - a source must never break a triage
                return self._result("error", type(exc).__name__)
        return self._result("error", "rate limit")

    def _lookup(self, sha256: str, max_wait: float) -> SourceResult:
        raise NotImplementedError
