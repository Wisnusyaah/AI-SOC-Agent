"""The shared parts of the intel sources: result type, text cleaning, rate limiter and Source.check."""

from __future__ import annotations

import pytest
import requests

from src.integrations.intel.base import (
    RateLimiter, RateLimitTimeout, Source, SourceResult, clean_text,
)

from tests.integrations.intel.fakes import FakeResponse

HASH = "a" * 64


class Clock:
    def __init__(self):
        self.now_value = 0.0
        self.sleeps = []

    def now(self):
        return self.now_value

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now_value += seconds


class Scripted(Source):
    """A source whose answers come from a list; an exception in the list is raised."""

    name = "Scripted"

    def __init__(self, *steps, **kwargs):
        kwargs.setdefault("api_key", "k")
        super().__init__(**kwargs)
        self.steps = list(steps)
        self.calls = 0

    def _lookup(self, sha256, max_wait):
        self.calls += 1
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def hit():
    return SourceResult("Scripted", "found", "bad")


def test_clean_text_cuts_strips_and_neutralises_tags():
    text = clean_text("a\x00b\n<c>" + "x" * 200)
    assert "\x00" not in text and "\n" not in text and "<" not in text and ">" not in text
    assert text.startswith("a b (c)") and len(text) <= 80


def test_a_source_result_survives_a_round_trip():
    result = SourceResult("VirusTotal", "found", "3 malicious", {"a": 1}, "https://x")
    assert SourceResult.from_dict(result.to_dict()) == result


def test_the_limiter_waits_for_a_slot_and_gives_up_past_max_wait():
    clock = Clock()
    limiter = RateLimiter(2, 60.0, clock=clock.now, sleep=clock.sleep)
    limiter.acquire()
    limiter.acquire()
    with pytest.raises(RateLimitTimeout):
        limiter.acquire(max_wait=5)
    assert clock.sleeps == []  # it did not wait, it gave up
    limiter.acquire()  # waits for the first call to leave the window
    assert clock.now_value >= 60


def test_check_skips_without_a_key_and_makes_no_call():
    source = Scripted(hit(), api_key="  ")
    result = source.check(HASH)
    assert (result.status, result.summary) == ("skipped", "API key not set")
    assert source.calls == 0


def test_429_waits_the_retry_after_once_then_succeeds():
    sleeps = []
    limited = requests.HTTPError("429", response=FakeResponse(429, headers={"Retry-After": "3"}))
    source = Scripted(limited, hit(), sleep=sleeps.append)
    assert source.check(HASH).status == "found"
    assert sleeps == [3] and source.calls == 2


def test_429_with_a_long_retry_after_is_an_error_without_waiting():
    sleeps = []
    limited = requests.HTTPError("429", response=FakeResponse(429, headers={"Retry-After": "600"}))
    source = Scripted(limited, hit(), sleep=sleeps.append)
    result = source.check(HASH)
    assert (result.status, result.summary) == ("error", "rate limit")
    assert sleeps == [] and source.calls == 1


def test_a_second_429_is_an_error():
    limited = lambda: requests.HTTPError("429", response=FakeResponse(429, headers={"Retry-After": "1"}))  # noqa: E731
    source = Scripted(limited(), limited(), sleep=lambda s: None)
    assert source.check(HASH).status == "error" and source.calls == 2


def test_other_http_errors_give_status_only():
    boom = requests.HTTPError("server said <html>secret</html>", response=FakeResponse(500))
    result = Scripted(boom).check(HASH)
    assert (result.status, result.summary) == ("error", "HTTP 500")


def test_an_unexpected_exception_gives_its_class_name_and_never_the_key():
    source = Scripted(RuntimeError("secret-key-123"), api_key="secret-key-123")
    result = source.check(HASH)
    assert (result.status, result.summary) == ("error", "RuntimeError")
    assert "secret-key-123" not in repr(result)


def test_a_limiter_timeout_is_skipped_quota_full():
    result = Scripted(RateLimitTimeout()).check(HASH)
    assert (result.status, result.summary) == ("skipped", "quota full")


def test_429_without_retry_after_is_an_error_without_waiting():
    """A daily-quota 429 usually has no header: waiting a guessed 20 s on every job would eat the budget."""
    sleeps = []
    limited = requests.HTTPError("429", response=FakeResponse(429, headers={}))
    source = Scripted(limited, hit(), sleep=sleeps.append)
    result = source.check(HASH)
    assert (result.status, result.summary) == ("error", "rate limit")
    assert sleeps == [] and source.calls == 1
