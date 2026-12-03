"""The cache, the tiering of sources, the time budget and the service built from config."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta

import pytest

from src.integrations.intel import service as service_module
from src.integrations.intel.base import RateLimiter, SourceResult
from src.integrations.intel.service import IntelCache, IntelService, get_intel_service, reset_intel_service
from src.integrations.intel.virustotal import VirusTotal

from tests.integrations.intel.fakes import FakeHttp

H1, H2 = "a1" * 32, "b2" * 32


class Clock:
    def __init__(self):
        self.value = datetime(2026, 12, 2, 10, 0, 0)

    def __call__(self):
        return self.value


class Stub:
    """A source with no HTTP: answers with ``result`` (or raises ``boom``, or blocks on ``hold``)."""

    def __init__(self, name, tier=1, status="not_found", boom=None, hold=None):
        self.name, self.tier, self.status, self.boom, self.hold = name, tier, status, boom, hold
        self.calls = []

    def check(self, sha256, max_wait=20.0):
        self.calls.append((sha256, max_wait))
        if self.hold is not None:
            self.hold.wait(3)
        if self.boom:
            raise self.boom
        return SourceResult(self.name, self.status, f"{self.name} says {self.status}")


@pytest.fixture
def cache():
    clock = Clock()
    cache = IntelCache(now=clock)
    cache.clock = clock
    return cache


def make(sources, cache, **kwargs):
    return IntelService(sources, cache, **kwargs)


def by_source(item):
    return {r.source: r for r in item.results}


# -- cache ---------------------------------------------------------------------------
@pytest.mark.parametrize("status, fresh, stale", [
    ("found", timedelta(days=6), timedelta(days=8)),
    ("clean", timedelta(days=6), timedelta(days=8)),
    ("not_found", timedelta(hours=23), timedelta(hours=25)),
])
def test_each_ttl(cache, status, fresh, stale):
    cache.put(H1, SourceResult("VirusTotal", status, "x", {"a": 1}))
    cache.clock.value += fresh
    assert cache.get(H1, "VirusTotal").data == {"a": 1}
    cache.clock.value += stale - fresh
    assert cache.get(H1, "VirusTotal") is None


def test_error_and_skipped_are_never_stored(cache):
    cache.put(H1, SourceResult("VirusTotal", "error", "HTTP 500"))
    cache.put(H1, SourceResult("VirusTotal", "skipped", "quota full"))
    assert cache.get(H1, "VirusTotal") is None


def test_a_newer_answer_replaces_the_old_one(cache):
    cache.put(H1, SourceResult("ThreatFox", "not_found", "not found"))
    cache.put(H1, SourceResult("ThreatFox", "found", "Lumma"))
    assert cache.get(H1, "ThreatFox").status == "found"


def test_a_cached_answer_makes_no_source_call(cache):
    source = Stub("MalwareBazaar", status="found")
    service = make([source], cache)
    first = service.lookup([(H1, "process a.exe")])
    second = service.lookup([(H1, "process a.exe")])
    assert len(source.calls) == 1
    assert first[0].results == second[0].results and first[0].role == "process a.exe"


# -- tiering -------------------------------------------------------------------------
def test_virustotal_is_skipped_when_an_earlier_source_found_the_hash(cache):
    vt, mb, tf = Stub("VirusTotal", tier=2), Stub("MalwareBazaar", status="found"), Stub("ThreatFox")
    item = make([vt, mb, tf], cache).lookup([(H1, "process a.exe")])[0]
    assert vt.calls == []
    assert [r.source for r in item.results] == ["VirusTotal", "MalwareBazaar", "ThreatFox"]  # display order kept
    assert by_source(item)["VirusTotal"].status == "skipped" and "already found" in by_source(item)["VirusTotal"].summary


def test_virustotal_runs_when_nothing_was_found(cache):
    vt, mb = Stub("VirusTotal", tier=2, status="clean"), Stub("MalwareBazaar")
    item = make([vt, mb], cache).lookup([(H1, "process a.exe")])[0]
    assert len(vt.calls) == 1 and by_source(item)["VirusTotal"].status == "clean"


def test_one_source_failing_does_not_stop_the_others(cache):
    bad, good = Stub("MalwareBazaar", boom=RuntimeError("x")), Stub("ThreatFox", status="found")
    item = make([bad, good], cache).lookup([(H1, "process a.exe")])[0]
    assert by_source(item)["MalwareBazaar"].status == "error" and by_source(item)["MalwareBazaar"].summary == "RuntimeError"
    assert by_source(item)["ThreatFox"].status == "found"


def test_a_failed_answer_is_not_cached(cache):
    bad = Stub("MalwareBazaar", boom=RuntimeError("x"))
    service = make([bad], cache)
    service.lookup([(H1, "r")])
    service.lookup([(H1, "r")])
    assert len(bad.calls) == 2


def test_every_hash_gets_its_own_row(cache):
    items = make([Stub("ThreatFox")], cache).lookup([(H1, "process a.exe"), (H2, "parent zsh")])
    assert [(i.sha256, i.role) for i in items] == [(H1, "process a.exe"), (H2, "parent zsh")]


# -- budget --------------------------------------------------------------------------
def test_a_slow_source_is_skipped_as_a_timeout_when_the_budget_ends(cache):
    hold = threading.Event()
    slow, quick = Stub("MalwareBazaar", hold=hold), Stub("ThreatFox", status="found")
    started = time.monotonic()
    item = make([slow, quick], cache, budget_seconds=0.3).lookup([(H1, "r")])[0]
    hold.set()
    assert time.monotonic() - started < 2.0
    assert (by_source(item)["MalwareBazaar"].status, by_source(item)["MalwareBazaar"].summary) == ("skipped", "timeout")
    assert by_source(item)["ThreatFox"].status == "found"


def test_virustotal_that_would_wait_too_long_is_skipped_inside_the_budget(cache):
    limiter = RateLimiter(1, 60.0)
    limiter.acquire()  # this minute's only slot is taken
    http = FakeHttp()
    vt = VirusTotal(api_key="k", http=http, limiter=limiter)
    started = time.monotonic()
    item = make([vt, Stub("ThreatFox")], cache, budget_seconds=5).lookup([(H1, "r")])[0]
    assert time.monotonic() - started < 3 and http.calls == []
    assert (by_source(item)["VirusTotal"].status, by_source(item)["VirusTotal"].summary) == ("skipped", "quota full")


def test_hashes_after_the_budget_are_skipped_not_looked_up(cache):
    source = Stub("MalwareBazaar")
    items = make([source], cache, budget_seconds=0).lookup([(H1, "r1"), (H2, "r2")])
    assert source.calls == [] and all(i.results[0].summary == "timeout" for i in items)


# -- the service built from config ---------------------------------------------------
@pytest.fixture
def config(monkeypatch):
    holder = {"section": {}}
    monkeypatch.setattr(service_module, "get_section", lambda name, default=None: holder["section"] if name == "intel" else {})
    reset_intel_service()
    return holder


@pytest.mark.parametrize("section", [
    {},
    {"enabled": False, "abusech": {"api_key": "k"}},
    {"abusech": {"api_key": ""}, "virustotal": {"api_key": ""}},
    {"abusech": {"api_key": "   "}},  # a sealed key that could not be opened becomes ""
    {"abusech": "oops", "virustotal": None},
])
def test_no_service_without_config_or_keys(config, section):
    config["section"] = section
    assert get_intel_service() is None


def test_one_key_builds_a_service_with_the_other_source_keyless(config):
    config["section"] = {"abusech": {"api_key": "abuse-key"}}
    sources = {s.name: s for s in get_intel_service().sources}
    assert set(sources) == {"VirusTotal", "MalwareBazaar", "ThreatFox"}
    assert sources["MalwareBazaar"].api_key == sources["ThreatFox"].api_key == "abuse-key"
    assert sources["VirusTotal"].api_key == ""


def test_the_service_is_reused_until_the_config_changes(config):
    config["section"] = {"virustotal": {"api_key": "vt"}, "vt_requests_per_minute": 4}
    first = get_intel_service()
    assert get_intel_service() is first
    config["section"] = {"virustotal": {"api_key": "vt"}, "vt_requests_per_minute": 10}
    assert get_intel_service() is not first


def test_zero_requests_per_minute_means_no_limiter(config):
    config["section"] = {"virustotal": {"api_key": "vt"}, "vt_requests_per_minute": 0}
    vt = next(s for s in get_intel_service().sources if s.name == "VirusTotal")
    assert vt.limiter is None
