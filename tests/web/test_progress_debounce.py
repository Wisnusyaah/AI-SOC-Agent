"""The progress of a running chat prompt is saved to disk in bursts, not on every step."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

from src.ai_controller.session_manager import SessionManager, SessionType
from src.ai_controller.web import server as web_server


def test_progress_update_debounces_disk_writes(tmp_path, monkeypatch):
    manager = SessionManager(str(tmp_path))
    session = manager.create_session("s1", SessionType.MANUAL)
    entry = manager.add_entry(session.id, "run triage")

    saves = {"count": 0}
    original = manager._save_session

    def counting_save(sess):
        saves["count"] += 1
        original(sess)

    monkeypatch.setattr(manager, "_save_session", counting_save)
    monkeypatch.setattr(web_server, "session_manager", manager)
    monkeypatch.setattr(web_server, "broadcast_to_session", AsyncMock())
    web_server._progress_flush_tasks.clear()
    saves["count"] = 0

    on_progress = web_server._live_progress(session.id, entry.id)

    async def _burst():
        for i in range(5):
            await on_progress([{"step": i}])
        # In-memory updates only; debounce not fired yet
        assert saves["count"] == 0
        await asyncio.sleep(web_server._PROGRESS_FLUSH_DELAY_S + 0.25)
        assert saves["count"] >= 1
        count_after_debounce = saves["count"]
        await web_server._flush_progress_now(session.id)
        # Final flush writes at most once more
        assert saves["count"] <= count_after_debounce + 1

    asyncio.run(_burst())
    assert saves["count"] <= 3
