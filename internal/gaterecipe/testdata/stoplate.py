"""Synthetic leg: an adopted process starts a stubborn new session on TERM."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

root = Path(os.environ["GATESTOP_FIXTURE_DIR"])
signals = {signal.SIGINT, signal.SIGTERM}
# The child inherits the mask across fork and exec. No delivery can race its
# readiness even if the supervisor finds it before Python starts.
signal.pthread_sigmask(signal.SIG_BLOCK, signals)


def mark(name, value):
    (root / name).write_text(str(value))


def launch(role):
    return subprocess.Popen([sys.executable, __file__, role], start_new_session=True)


def wait_for(predicate):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise RuntimeError("fixture was not ready")


def receive():
    info = signal.sigtimedwait(signals, 100)
    if info is None:
        raise RuntimeError("fixture received no signal")
    return signal.Signals(info.si_signo)


role = sys.argv[1]
if role == "launcher":
    launch("parent")
    wait_for(lambda: (root / "parent.ready").exists())
elif role == "parent":
    parent = os.getppid()
    mark("parent.ready", parent)
    wait_for(lambda: os.getppid() != parent)
    mark("ready", "ready")
    first = receive()
    began = time.monotonic()
    mark("parent.first", first.name)
    if first == signal.SIGINT and receive() == signal.SIGTERM:
        mark("parent.grace", time.monotonic() - began)
        mark("parent.on-term", os.getppid())
        launch("late").wait(timeout=40)
elif role == "late":
    first = receive()
    mark("late.first", first.name)
    if signal.sigtimedwait({signal.SIGTERM}, 40) is not None:
        mark("late.term", "TERM")
    else:
        mark("late.timed-out", "timeout")
elif role == "outside":
    mark("outside.ready", "ready")
    info = signal.sigtimedwait(signals, 110)
    if info is not None:
        mark("outside.first", signal.Signals(info.si_signo).name)
