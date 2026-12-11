"""
The triage worker as a child process of ``python app.py``.

Polling and triage run in their own process (``python -m src.triage.worker``) and read the on/off switches of the
Triage page from the database. For a local run ``app.py`` starts that process itself, so one command gives the whole
app, as before. In Docker the ``triage-worker`` service runs it instead and ``SAMIGPT_START_WORKER=0`` keeps the web
container from starting a second one.

A worker that exits by itself is started again after ``restart_delay``. ``stop`` ends it: where a signal reaches the
worker (POSIX) it is asked to stop at once and lets its jobs finish; on Windows the console's Ctrl+C already reached
it, so ``stop`` first waits for it. A worker that does not stop within ``grace`` is terminated, then killed.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from typing import Any, Callable, List, Optional, Sequence

from ..core.logging import get_logger

logger = get_logger("sami.triage.worker_process")

RESTART_DELAY_SECONDS = 10.0
GRACE_SECONDS = 15.0


def worker_command() -> List[str]:
    """The worker module, under this Python, waiting for Falcon and an LLM during first-time setup."""
    return [sys.executable, "-m", "src.triage.worker", "--wait-for-config"]


class WorkerProcess:
    def __init__(
        self,
        command: Optional[Sequence[str]] = None,
        *,
        popen: Callable[[List[str]], Any] = subprocess.Popen,
        restart_delay: float = RESTART_DELAY_SECONDS,
        grace: float = GRACE_SECONDS,
        polite_terminate: bool = os.name != "nt",
    ) -> None:
        self.command = list(command or worker_command())
        self._popen = popen
        self.restart_delay = restart_delay
        self.grace = grace
        self.polite_terminate = polite_terminate
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._child: Any = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._supervise, name="triage-worker-process", daemon=True)
        self._thread.start()

    def _supervise(self) -> None:
        while not self._stopping.is_set():
            with self._lock:
                if self._stopping.is_set():
                    return
                try:
                    self._child = self._popen(self.command)
                except OSError:
                    self._child = None
                    logger.exception("Could not start the triage worker")
            child = self._child
            if child is not None:
                logger.info("Triage worker started")
                code = child.wait()
                if self._stopping.is_set():
                    return
                logger.warning("Triage worker exited with code %s; starting it again in %ss", code, self.restart_delay)
            self._stopping.wait(self.restart_delay)

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            child = self._child
        if child is not None and child.poll() is None:
            if self.polite_terminate:
                child.terminate()
            try:
                child.wait(timeout=self.grace)
            except subprocess.TimeoutExpired:
                logger.warning("Triage worker did not stop within %ss; ending it", self.grace)
                if not self.polite_terminate:
                    child.terminate()
                    try:
                        child.wait(timeout=self.grace)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                else:
                    child.kill()
                    child.wait()
        if self._thread is not None:
            self._thread.join(timeout=self.grace)
