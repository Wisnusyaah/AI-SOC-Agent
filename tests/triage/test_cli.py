"""python -m src.triage.worker: start-up checks and --once."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest

from src.triage import worker as worker_module
from src.triage.poller import PollResult
from src.triage.queue import JobQueue
from src.triage.worker import Worker, main, serve

from tests.detections.test_store import det
from tests.triage.test_worker import FakeRunner, findings
from src.detections.store import get_store


def _built(edr):
    return SimpleNamespace(server=SimpleNamespace(edr_client=edr), integrations={})


def test_without_falcon_it_refuses_to_start(monkeypatch, capsys):
    monkeypatch.setattr("src.mcp.factory.build_mcp_server", lambda: _built(None))
    assert main(["--once"]) == 2
    assert "Falcon is not configured" in capsys.readouterr().err


def test_without_an_llm_it_says_so(monkeypatch, capsys):
    monkeypatch.setattr("src.mcp.factory.build_mcp_server", lambda: _built(SimpleNamespace()))

    def boom(server):
        raise RuntimeError("no model configured")

    monkeypatch.setattr(worker_module, "build_runner", boom)
    assert main(["--once"]) == 2
    assert "No usable LLM provider: no model configured" in capsys.readouterr().err


class _Poller:
    def __init__(self, store, queue, error=None):
        self.store, self.queue, self.error, self.closed = store, queue, error, False

    def poll_once(self):
        if self.error:
            return PollResult(error=self.error)
        self.store.ingest([det("d1"), det("d2", endpoint="dev-002")])
        return PollResult(new=2, queued=self.queue.enqueue_new())

    def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_once_polls_then_works_the_queue_dry_and_exits():
    store = get_store()
    queue = JobQueue(store.engine, retry_base=timedelta(seconds=0))
    poller = _Poller(store, queue)
    worker = Worker(queue, FakeRunner(), concurrency=2, idle_interval=0.02)
    await serve(worker, poller, poll_interval=1, once=True)
    assert worker.processed == 2 and len(findings(store)) == 2
    assert poller.closed


@pytest.mark.asyncio
async def test_once_stops_with_the_error_when_the_poll_fails():
    store = get_store()
    queue = JobQueue(store.engine)
    poller = _Poller(store, queue, error="RuntimeError: Falcon 401")
    with pytest.raises(SystemExit, match="Falcon 401"):
        await serve(Worker(queue, FakeRunner()), poller, poll_interval=1, once=True)
