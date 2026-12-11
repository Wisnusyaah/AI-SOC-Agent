"""The triage worker that ``python app.py`` starts next to the web UI, as a child process."""

import subprocess
import sys
import threading
import time

import pytest

import app
from src.triage.worker_process import WorkerProcess, worker_command


class FakeChild:
    """Stands in for a Popen: runs until told to exit, terminated or killed."""

    def __init__(self, exits_on_terminate=True):
        self.returncode = None
        self.terminated = False
        self.killed = False
        self.exits_on_terminate = exits_on_terminate
        self._done = threading.Event()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if not self._done.wait(timeout):
            raise subprocess.TimeoutExpired("worker", timeout)
        return self.returncode

    def terminate(self):
        self.terminated = True
        if self.exits_on_terminate:
            self.exit(1)

    def kill(self):
        self.killed = True
        self.exit(-9)

    def exit(self, code):
        self.returncode = code
        self._done.set()


class FakePopen:
    def __init__(self, **child_options):
        self.children = []
        self.commands = []
        self.child_options = child_options

    def __call__(self, command):
        self.commands.append(list(command))
        child = FakeChild(**self.child_options)
        self.children.append(child)
        return child


def wait_until(condition, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


def test_the_worker_command_runs_the_worker_module_and_waits_for_first_time_setup():
    assert worker_command() == [sys.executable, "-m", "src.triage.worker", "--wait-for-config"]


def test_start_launches_the_worker_once():
    popen = FakePopen()
    process = WorkerProcess(popen=popen, restart_delay=0.01, grace=0.05)

    process.start()
    try:
        assert wait_until(lambda: len(popen.children) == 1)
        time.sleep(0.05)
        assert popen.commands == [worker_command()]
    finally:
        process.stop()


def test_a_worker_that_exits_by_itself_is_started_again():
    popen = FakePopen()
    process = WorkerProcess(popen=popen, restart_delay=0.01, grace=0.05)

    process.start()
    try:
        assert wait_until(lambda: len(popen.children) == 1)
        popen.children[0].exit(1)
        assert wait_until(lambda: len(popen.children) == 2)
    finally:
        process.stop()


def test_stop_ends_the_worker_and_does_not_start_it_again():
    popen = FakePopen()
    process = WorkerProcess(popen=popen, restart_delay=0.01, grace=0.05)
    process.start()
    assert wait_until(lambda: len(popen.children) == 1)

    process.stop()

    assert popen.children[0].poll() is not None
    time.sleep(0.1)
    assert len(popen.children) == 1


def test_stop_asks_politely_where_a_signal_lets_the_worker_finish_its_jobs():
    popen = FakePopen()
    process = WorkerProcess(popen=popen, restart_delay=0.01, grace=0.05, polite_terminate=True)
    process.start()
    assert wait_until(lambda: len(popen.children) == 1)

    started = time.monotonic()
    process.stop()

    assert popen.children[0].terminated and not popen.children[0].killed
    assert time.monotonic() - started < 1.0


def test_on_windows_stop_waits_for_ctrl_c_to_reach_the_worker_before_ending_it():
    popen = FakePopen()
    process = WorkerProcess(popen=popen, restart_delay=0.01, grace=0.3, polite_terminate=False)
    process.start()
    assert wait_until(lambda: len(popen.children) == 1)
    child = popen.children[0]
    threading.Timer(0.05, child.exit, args=(0,)).start()  # the console's Ctrl+C reached it

    process.stop()

    assert child.returncode == 0 and not child.terminated


def test_a_worker_that_will_not_stop_is_killed():
    popen = FakePopen(exits_on_terminate=False)
    process = WorkerProcess(popen=popen, restart_delay=0.01, grace=0.05, polite_terminate=True)
    process.start()
    assert wait_until(lambda: len(popen.children) == 1)

    process.stop()

    assert popen.children[0].terminated and popen.children[0].killed


def test_a_worker_that_cannot_be_launched_is_tried_again_and_stop_still_returns():
    calls = []

    def failing_popen(command):
        calls.append(command)
        raise OSError("no python")

    process = WorkerProcess(popen=failing_popen, restart_delay=0.01, grace=0.05)
    process.start()
    assert wait_until(lambda: len(calls) >= 2)

    process.stop()


@pytest.mark.parametrize(
    ("argv", "environ", "wanted"),
    [
        ([], {}, True),
        (["--no-worker"], {}, False),
        ([], {"SAMIGPT_START_WORKER": "0"}, False),
        ([], {"SAMIGPT_START_WORKER": "false"}, False),
        ([], {"SAMIGPT_START_WORKER": "1"}, True),
    ],
)
def test_python_app_py_starts_the_worker_unless_told_not_to(argv, environ, wanted):
    assert app.worker_wanted(app.parse_args(argv), environ) is wanted
