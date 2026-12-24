"""Deterministic ownership races for the Linux gate stop supervisor.

Each scenario runs gate-stop.py's real shutdown code as a child subreaper
over real processes and pidfds, with unchanged GRACE and LIMIT. The seams
control what the supervisor sees while the processes run:

final-scan-reparent
    The recipe and an owned holder ignore INT and TERM. At the first /proc
    scan at or after the 90 s limit the holder forks a stubborn child; right
    after the scan reads that child's parent, the holder is killed and the
    child is reparented to the supervisor while the scan is still running.
final-sweep-exit-after-fork
    The recipe and an owned holder ignore INT and TERM. As the final sweep
    sends the holder KILL, the holder forks B, which the sweep's /proc read has
    not seen. B is reparented to the supervisor; the next read sees B alive,
    then B forks C and exits before the supervisor can adopt it, so C is only
    visible, under the supervisor, to a later read.
final-sweep-live-adoption-failure
    A nested subreaper adopts a live child. Two adoption reads for that child
    fail while its pidfd is not readable, one before and one after the nested
    subreaper is KILLed. A third pass must see and stop the child.
zombie-leader
    An owned process's main thread exits while another thread runs, so /proc
    shows it as a zombie although it is alive and still has a child. The
    recipe exits 0; both must be stopped, by INT, before the supervisor returns.
final-sweep-cap
    The recipe exits 0 and leaves a stubborn holder. Once the final sweep has
    sent its first KILL, a new process appears on every /proc read, so the
    sweep hits its pass cap. Pre-started sleeping processes, hidden from the
    supervisor until each read, stand in for a fork storm. Advance the
    supervisor's clock after INT to exercise the cap, not wall-clock timing.
    The run must return UNSETTLED and every revealed process must die by KILL.
reused-pid-stopped, reused-pid-not-credited
    The recipe exits 7 and is reaped. A new descendant then appears under the
    recipe's freed PID number, as it would after PID reuse: it waits for a
    signal, or it has already exited and waits to be reaped. Real reuse cannot
    be forced without privileges, so a translation of numbers between the
    supervisor and /proc stands in for it; every pidfd and signal still
    reaches the real process.

Exit 0: pass. Exit 1: the supervisor lost a process or credited the wrong
status (red). Exit 2: the fixture never reached the race (no verdict).
"""

from __future__ import annotations

import builtins
import ctypes
import importlib.util
import io
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
from collections.abc import Callable
from pathlib import Path
from typing import Literal, TypedDict


class Invalid(Exception):
    pass


class RaceState(TypedDict):
    race: Literal[False, "forked", "reparented", "b-adoptable", "c-forked", "reused"]
    recipe_reaped: bool
    child: int | None


def fixture(role, root, mode):
    """A process in the recipe's tree. It never outlives its self-timeout."""
    root = Path(root)

    def publish(name, value):
        temp = root / (name + ".tmp")
        temp.write_text(str(value))
        os.replace(temp, root / name)

    if role == "holder":
        # Detached, as a test binary that starts its own session is. The kernel
        # never reuses a PID while it still names a live session or group, so
        # the recipe's number can only be reused once nothing remains in them.
        os.setsid()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)

        def spawn(_sig, _frame):
            pid = os.fork()
            if pid == 0:
                child(root, mode, publish)
                os._exit(0)
            while not (root / "child.pid").exists():
                time.sleep(0.005)
            if mode not in ("stubborn", "relay"):
                os._exit(0)  # Leave the child to the supervisor, unreaped.

        signal.signal(signal.SIGUSR1, spawn)
        publish("holder.pid", os.getpid())
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            time.sleep(0.5)
        os._exit(4)
    if role == "subreaper":
        become_subreaper()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        launcher = os.fork()
        if launcher == 0:
            if os.fork() == 0:
                child(root, "stubborn", publish)
            os._exit(0)
        os.waitpid(launcher, 0)
        publish("holder.pid", os.getpid())
        time.sleep(30)
        os._exit(4)
    if role == "leader":
        import threading

        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_DFL)  # The main thread will be gone.
        pid = os.fork()
        if pid == 0:
            publish("child.pid", os.getpid())
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                time.sleep(0.05)
            publish("child.timeout", "timeout")
            os._exit(3)

        def worker():
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                time.sleep(0.05)
            publish("leader.timeout", "timeout")
            os._exit(3)

        threading.Thread(target=worker, daemon=True).start()
        while not (root / "child.pid").exists():
            time.sleep(0.005)
        publish("holder.pid", os.getpid())
        ctypes.CDLL(None).pthread_exit(None)
    if role == "pool":
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        pool = []
        for _ in range(POOL):
            pid = os.fork()
            if pid == 0:
                deadline = time.monotonic() + 150
                while time.monotonic() < deadline:
                    time.sleep(0.5)
                os._exit(4)
            pool.append(pid)
        publish("pool.pids", " ".join(map(str, pool)))
        publish("holder.pid", os.getpid())
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            time.sleep(0.5)
        os._exit(4)
    raise SystemExit(f"unknown role {role}")


# More than the final sweep's pass cap can adopt one per pass.
POOL = 80


def child(root, mode, publish):
    if mode == "relay":
        # B: forks C on request, then exits without waiting for it.
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)

        def spawn(_sig, _frame):
            if os.fork() == 0:
                child(root, "stubborn-c", publish)
                os._exit(0)
            while not (root / "grandchild.pid").exists():
                time.sleep(0.002)
            os._exit(0)

        signal.signal(signal.SIGUSR1, spawn)
        publish("child.pid", os.getpid())
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            time.sleep(0.05)
        os._exit(3)
    if mode == "stubborn-c":
        signal.signal(signal.SIGUSR1, signal.SIG_DFL)
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        publish("grandchild.pid", os.getpid())
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            time.sleep(0.05)
        os._exit(3)
    if mode == "quick":
        publish("child.pid", os.getpid())
        os._exit(0)
    if mode == "stubborn":
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
    else:

        def stop(sig, _frame):
            publish("child.signal", signal.Signals(sig).name)
            os._exit(0)

        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, stop)
    publish("child.pid", os.getpid())
    deadline = time.monotonic() + (120 if mode == "stubborn" else 30)
    while time.monotonic() < deadline:
        time.sleep(0.05)
    publish("child.timeout", "timeout")
    os._exit(3)


def stat_of(pid):
    """Real (state, PPID) of pid, or None."""
    try:
        with builtins.open(f"/proc/{pid}/stat", "rb") as stat:
            fields = stat.read().rpartition(b") ")[2].split()
        return fields[0].decode(), int(fields[1])
    except (FileNotFoundError, ProcessLookupError):
        return None


def wait_for(predicate, seconds, failure):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.005)
    raise Invalid(failure)


class Handle:
    """The driver's own pidfd for a fixture it has verified by parentage."""

    def __init__(self, pid, parent, allow=()):
        self.pid = pid
        self.fd = os.pidfd_open(pid)
        seen = stat_of(pid)
        if self.exited() or seen is None or seen[1] not in (parent, *allow):
            os.close(self.fd)
            raise Invalid(f"fixture {pid} is not the child of {parent}")

    def exited(self):
        return bool(select.select([self.fd], [], [], 0)[0])

    def kill(self):
        if not self.exited():
            try:
                signal.pidfd_send_signal(self.fd, signal.SIGKILL)
            except ProcessLookupError:
                pass  # It exited between poll and KILL.


class Seams:
    """Stands between the supervisor and /proc and waitpid, nothing else."""

    def __init__(self):
        self.reused = None  # (freed number, real PID now shown under it)
        self.hidden = set()  # real PIDs the supervisor cannot see yet
        self.pidfds = {}  # the supervisor's pidfds, to the real PID
        self.before_scan = lambda: None
        self.on_stat = lambda pid, raw: raw
        self.on_reap: Callable[[int, int], None] = lambda pid, status: None
        self.on_send: Callable[[int | None, int, int], None] = lambda pid, sig, fd: None
        # Real PIDs for which the supervisor's KILL syscall succeeded.
        self.killed = set()

    def to_real(self, pid):
        if pid in self.hidden:
            return None
        if self.reused:
            if pid == self.reused[0]:
                return self.reused[1]
            if pid == self.reused[1]:
                return None
        return pid

    def to_seen(self, pid):
        if self.reused:
            if pid == self.reused[1]:
                return self.reused[0]
            if pid == self.reused[0]:
                raise Invalid("the kernel reused the freed number for real")
        return pid

    def install(self, module):
        seams, real = self, os

        class Os:
            def __getattr__(self, name):
                return getattr(real, name)

            def scandir(self, path):
                if path != "/proc":
                    return real.scandir(path)
                seams.before_scan()
                with real.scandir("/proc") as entries:
                    names = [entry.name for entry in entries]
                shown = []
                for name in names:
                    if name.isdecimal():
                        if int(name) in seams.hidden:
                            continue
                        name = str(seams.to_seen(int(name)))
                    shown.append(types.SimpleNamespace(name=name))
                return Listing(shown)

            def pidfd_open(self, pid, flags=0):
                target = seams.to_real(pid)
                if target is None:
                    raise ProcessLookupError(pid)
                fd = real.pidfd_open(target, flags)
                seams.pidfds[fd] = target
                return fd

            def waitpid(self, pid, options):
                if pid > 0:
                    target = seams.to_real(pid)
                    if target is None:
                        raise Invalid("waitpid targeted a process hidden by the fixture")
                    pid = target
                reaped, status = real.waitpid(pid, options)
                if reaped:
                    seams.on_reap(reaped, status)
                    reaped = seams.to_seen(reaped)
                return reaped, status

        def open_seam(path, mode="r", *args, **kwargs):
            match = re.fullmatch(r"/proc/(\d+)/stat", str(path))
            if not match:
                return builtins.open(path, mode, *args, **kwargs)
            seen = int(match[1])
            target = seams.to_real(seen)
            if target is None:
                raise FileNotFoundError(path)
            with builtins.open(f"/proc/{target}/stat", "rb") as stat:
                raw = stat.read()
            raw = seams.translate(seams.on_stat(seen, raw))
            return io.BytesIO(raw) if "b" in mode else io.StringIO(raw.decode())

        class Signal:
            def __getattr__(self, name):
                return getattr(signal, name)

            def pidfd_send_signal(self, fd: int, sig: int, *args):
                pid = seams.pidfds.get(fd)
                seams.on_send(pid, sig, fd)
                signal.pidfd_send_signal(fd, sig, *args)
                if sig == signal.SIGKILL:
                    seams.killed.add(pid)

        module.os = Os()
        module.open = open_seam
        module.signal = Signal()

    def translate(self, raw):
        head, _, tail = raw.rpartition(b") ")
        pid, _, comm = head.partition(b" (")
        fields = tail.split(b" ")
        for index in (1, 2, 3):  # PPID, process group, session
            fields[index] = str(self.to_seen(int(fields[index]))).encode()
        return str(self.to_seen(int(pid))).encode() + b" (" + comm + b") " + b" ".join(fields)


class Listing:
    def __init__(self, entries):
        self.entries = entries

    def __enter__(self):
        return iter(self.entries)

    def __exit__(self, *_):
        return False

    def __iter__(self):
        return iter(self.entries)


def stopped(handle):
    """A process the supervisor has already sent KILL exits: no retry, no new signal."""
    try:
        wait_for(handle.exited, 5, "")
    except Invalid:
        return False
    return True


def load(helper):
    spec = importlib.util.spec_from_file_location("gatestop", helper)
    if spec is None or spec.loader is None:
        raise Invalid("cannot load the gate stop helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def become_subreaper():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int,) + (ctypes.c_ulong,) * 4
    if prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER, as the helper's main() does
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")


def live_adoption_failure(gs, seams, root):
    me = os.getpid()
    nested = subprocess.Popen(
        [
            sys.executable,
            __file__,
            "fixture",
            "subreaper",
            str(root),
            "stubborn",
        ]
    )
    owned = {}
    kid = None
    try:
        wait_for(
            lambda: (root / "holder.pid").exists() and (root / "child.pid").exists(),
            5,
            "nested subreaper did not adopt the fixture",
        )
        kid = Handle(int((root / "child.pid").read_text()), nested.pid)
        scans = reads = 0
        failed_under = []

        def before_scan():
            nonlocal scans, reads
            scans += 1
            reads = 0
            if scans == 2:
                # Reap the nested subreaper so its first (dead) adoption
                # failure cannot also keep the next pass open.
                if nested.pid not in seams.killed or nested.wait(timeout=5) != -signal.SIGKILL:
                    raise Invalid("nested subreaper did not receive the sweep's KILL")
                seen = stat_of(kid.pid)
                if kid.exited() or seen is None or seen[1] != me:
                    raise Invalid("live child was not reparented to the supervisor")

        def on_stat(pid, raw):
            nonlocal reads
            if pid != kid.pid or scans > 2:
                return raw
            reads += 1
            if reads == 1:
                return raw  # The snapshot sees the real candidate.
            parent = nested.pid if scans == 1 else me
            seen = stat_of(pid)
            if kid.exited() or seen is None or seen[1] != parent:
                raise Invalid("candidate was not alive under the expected parent at adoption")
            failed_under.append(parent)
            raise FileNotFoundError  # Only the verification read fails.

        seams.before_scan, seams.on_stat = before_scan, on_stat
        settled = gs.final_sweep(owned, set(), None)
        if failed_under != [nested.pid, me]:
            raise Invalid("did not reach both live adoption failures")
        if kid.pid not in seams.killed:
            if settled and not kid.exited():
                return 1, "red: final sweep settled after a second live adoption failure"
            return 1, "red: final sweep did not KILL the live candidate"
        if not settled or not stopped(kid):
            return 1, "red: final sweep did not settle after stopping the candidate"
        return (
            0,
            "pass: the second live adoption failure kept the sweep open until the child was KILLed",
        )
    finally:
        if kid is not None:
            kid.kill()
            os.close(kid.fd)
        nested.kill()
        nested.wait(timeout=5)
        if kid is not None:
            wait_for(lambda: os.waitpid(kid.pid, os.WNOHANG)[0], 5, "child was not reaped")
        for member in owned.values():
            member.close()


def run(scenario, helper, root):
    gs = load(helper)
    if (gs.GRACE, gs.LIMIT) != (60, 90):
        raise Invalid(f"deadlines changed: GRACE={gs.GRACE} LIMIT={gs.LIMIT}")
    become_subreaper()
    seams = Seams()
    seams.install(gs)
    if scenario == "final-sweep-live-adoption-failure":
        return live_adoption_failure(gs, seams, root)
    me = os.getpid()
    mode = {
        "final-scan-reparent": "stubborn",
        "final-sweep-exit-after-fork": "relay",
        "zombie-leader": "leader",
        "final-sweep-cap": "pool",
        "reused-pid-stopped": "cooperative",
        "reused-pid-not-credited": "quick",
    }[scenario]
    role = mode if mode in ("leader", "pool") else "holder"
    holder_cmd = f'{sys.executable} {Path(__file__).resolve()} fixture {role} "$ROOT" {mode}'
    if mode == "stubborn":
        script = f"trap '' INT TERM HUP; {holder_cmd} & while :; do sleep 1; done"
    elif mode == "relay":
        # No periodic children: nothing else may be in flux when the race runs.
        script = f"trap '' INT TERM HUP; {holder_cmd} & exec sleep 300"
    else:
        code = 0 if mode in ("leader", "pool") else 7
        script = (
            f'{holder_cmd} & while [ ! -s "$ROOT/holder.pid" ]; do sleep 0.01; done; exit {code}'
        )
    control, peer = socket.socketpair()
    recipe = subprocess.Popen(
        ["bash", "-c", script],
        env=dict(os.environ, ROOT=str(root)),
        pass_fds=(peer.fileno(),),
        start_new_session=True,
    )
    peer.close()
    handles = {}
    state: RaceState = {"race": False, "recipe_reaped": False, "child": None}

    def holder():
        if "holder" not in handles:
            pid = int((root / "holder.pid").read_text())
            parent = recipe.pid if not state["recipe_reaped"] else me
            handles["holder"] = Handle(pid, parent)
        return handles["holder"]

    def fork_child():
        h = holder()
        signal.pidfd_send_signal(h.fd, signal.SIGUSR1)
        wait_for(lambda: (root / "child.pid").exists(), 5, "holder did not fork")
        return int((root / "child.pid").read_text())

    try:
        if mode == "stubborn":
            wait_for(lambda: (root / "holder.pid").exists(), 10, "holder did not start")
            holder()
            stop_at = time.monotonic()

            def before_scan():
                if state["race"] or time.monotonic() < stop_at + gs.LIMIT:
                    return
                state["race"] = "forked"
                pid = fork_child()
                handles["child"] = Handle(pid, handles["holder"].pid)
                state["child"] = pid

            def on_stat(pid, raw):
                if state["race"] == "forked" and pid == state["child"]:
                    state["race"] = "reparented"
                    # The scan has just read the holder as this child's parent.
                    handles["holder"].kill()
                    wait_for(
                        lambda: (seen := stat_of(pid)) is not None and seen[1] == me,
                        5,
                        "child was not reparented to the supervisor",
                    )
                return raw

            seams.before_scan, seams.on_stat = before_scan, on_stat
            began = time.monotonic()
            status = gs.supervise(control, recipe, lambda: stop_at)
            elapsed = time.monotonic() - began
            if state["race"] != "reparented":
                raise Invalid(f"the final scan never reached the race ({state['race']})")
            if elapsed < gs.LIMIT:
                raise Invalid(f"supervisor returned before the limit, after {elapsed:.1f}s")
            # At the limit the supervisor KILLs and returns; it never waits for
            # an exit, which would extend the limit. So the proof is that KILL
            # went to this process before the return, and that it then exits.
            if handles["child"].pid not in seams.killed:
                return 1, (
                    f"red: a descendant reparented during the final scan survived the "
                    f"supervisor's return after {elapsed:.1f}s without a KILL"
                )
            if not stopped(handles["child"]):
                return 1, "red: the reparented descendant outlived the supervisor's KILL"
            if status != 143:
                return 1, f"red: stopped run returned {status}, want 143"
            return 0, (
                f"pass: the descendant reparented during the final scan was stopped; "
                f"returned 143 after {elapsed:.1f}s"
            )

        if mode == "relay":
            wait_for(lambda: (root / "holder.pid").exists(), 10, "holder did not start")
            holder()
            stop_at = time.monotonic()

            killed = []

            def on_send(pid: int | None, sig: int, fd: int) -> None:
                if sig != signal.SIGKILL:
                    return
                # The sweep's read is done and the holder is about to get KILL.
                if pid == handles["holder"].pid and not state["race"]:
                    state["race"] = "forked"
                    b = fork_child()
                    handles["b"] = Handle(b, handles["holder"].pid)
                killed.append(os.dup(fd))  # The supervisor's own identity for it.

            def before_scan():
                if state["race"] == "forked":
                    # Everything the sweep KILLed has exited, so the only thing
                    # in flux in this pass is B, and nothing else unsettles it.
                    wait_for(
                        lambda: all(select.select([k], [], [], 0)[0] for k in killed),
                        5,
                        "a KILLed process did not exit",
                    )
                    b = handles["b"].pid
                    wait_for(
                        lambda: (seen := stat_of(b)) is not None and seen[1] == me,
                        5,
                        "B was not reparented",
                    )
                    state["race"] = "b-adoptable"

            def on_stat(pid, raw):
                if state["race"] == "b-adoptable" and pid == handles["b"].pid:
                    state["race"] = "c-forked"
                    # The read saw B alive; now B forks C and exits before adoption.
                    signal.pidfd_send_signal(handles["b"].fd, signal.SIGUSR1)
                    wait_for(lambda: (root / "grandchild.pid").exists(), 5, "B did not fork C")
                    c = int((root / "grandchild.pid").read_text())
                    wait_for(
                        lambda: (
                            handles["b"].exited()
                            and (seen := stat_of(c)) is not None
                            and seen[1] == me
                        ),
                        5,
                        "B did not exit, or C was not reparented",
                    )
                    handles["c"] = Handle(c, me)
                return raw

            seams.on_send, seams.before_scan, seams.on_stat = on_send, before_scan, on_stat
            began = time.monotonic()
            status = gs.supervise(control, recipe, lambda: stop_at)
            elapsed = time.monotonic() - began
            if state["race"] != "c-forked":
                raise Invalid(f"the final sweep never reached the race ({state['race']})")
            if elapsed < gs.LIMIT:
                raise Invalid(f"supervisor returned before the limit, after {elapsed:.1f}s")
            if handles["c"].pid not in seams.killed:
                return 1, (
                    "red: C, forked by a process that exited before the final sweep could adopt it, "
                    f"survived the supervisor's return after {elapsed:.1f}s without a KILL"
                )
            if not stopped(handles["c"]):
                return 1, "red: C outlived the supervisor's KILL"
            if status != 143:
                return 1, f"red: stopped run returned {status}, want 143"
            return 0, (
                f"pass: the child of a process that exited before adoption was stopped; "
                f"returned 143 after {elapsed:.1f}s"
            )

        if mode == "leader":
            wait_for(lambda: (root / "holder.pid").exists(), 10, "leader did not start")
            leader = int((root / "holder.pid").read_text())
            kid = int((root / "child.pid").read_text())

            def zombie_stat():
                seen = stat_of(leader)
                return seen if seen is not None and seen[0] == "Z" else None

            seen = wait_for(zombie_stat, 5, "leader's main thread did not exit")
            if len(os.listdir(f"/proc/{leader}/task")) < 1:
                raise Invalid("leader has no live thread")
            handles["leader"] = Handle(leader, seen[1], allow=(recipe.pid, me))
            handles["kid"] = Handle(kid, leader)
            status = gs.supervise(control, recipe, lambda: None)
            survivors = [name for name in ("leader", "kid") if not handles[name].exited()]
            if survivors:
                return (
                    1,
                    f"red: the zombie-state leader's tree survived the supervisor's return: {survivors}",
                )
            for name in ("leader.timeout", "child.timeout"):
                if (root / name).exists():
                    raise Invalid(f"{name}: the fixture stopped itself")
            if status != 0:
                return 1, f"red: the recipe's 0 became {status}"
            return 0, "pass: the leader that /proc showed as a zombie, and its child, were stopped"

        if mode == "pool":
            wait_for(lambda: (root / "holder.pid").exists(), 10, "pool did not start")
            pool = {int(p) for p in (root / "pool.pids").read_text().split()}
            seams.hidden.update(pool)
            holder_pid = int((root / "holder.pid").read_text())
            handles["holder"] = Handle(holder_pid, recipe.pid, allow=(me,))
            for pid in pool:
                handles[pid] = Handle(pid, holder_pid)
            revealed = []
            reaped = {}
            interrupted = advanced = False

            def clock():
                return time.monotonic() + (gs.LIMIT if advanced else 0)

            def sleep(seconds):
                nonlocal advanced
                if interrupted and not advanced:
                    # Advance only between polite-stop rounds, not on the
                    # INT that the final sweep itself may send before KILL.
                    advanced = True
                else:
                    time.sleep(seconds)

            def on_send(pid: int | None, sig: int, _fd: int) -> None:
                nonlocal interrupted
                if pid == holder_pid and sig == signal.SIGINT:
                    interrupted = True

            def before_scan():
                if holder_pid in seams.killed and seams.hidden:
                    wait_for(handles["holder"].exited, 5, "pool holder did not exit after KILL")
                    revealed.append(seams.hidden.pop())

            def on_reap(pid: int, status: int) -> None:
                if pid in pool:
                    reaped[pid] = os.waitstatus_to_exitcode(status)

            seams.on_send, seams.before_scan, seams.on_reap = on_send, before_scan, on_reap
            gs.time = types.SimpleNamespace(monotonic=clock, sleep=sleep)
            status = gs.supervise(control, recipe, lambda: None)
            if not advanced or len(revealed) != gs.PASSES - 1 or not seams.hidden:
                raise Invalid(f"the sweep did not reach its pass cap ({len(revealed)} revealed)")
            if status != gs.UNSETTLED:
                return (
                    1,
                    f"red: the capped sweep returned {status}, want UNSETTLED ({gs.UNSETTLED})",
                )
            # Read the kernel's exit statuses before the driver sends any KILL.
            for pid in revealed:
                if pid not in seams.killed or not stopped(handles[pid]):
                    return 1, "red: a revealed process did not exit after the supervisor's KILL"
                if pid not in reaped:
                    on_reap(*os.waitpid(pid, 0))  # The pidfd already shows exit.
                if reaped[pid] != -signal.SIGKILL:
                    return 1, "red: a revealed process did not die by SIGKILL"
            return 0, (
                f"pass: the sweep returned UNSETTLED ({status}); all {len(revealed)} revealed "
                "processes died by the supervisor's KILL before fixture cleanup"
            )

        def on_reap(pid: int, _status: int) -> None:
            if pid == recipe.pid:
                state["recipe_reaped"] = True

        def before_scan():
            if state["race"] or not state["recipe_reaped"]:
                return
            state["race"] = "reused"
            h = holder()
            pid = fork_child()
            wait_for(h.exited, 5, "holder did not exit")
            if mode == "quick":
                wait_for(lambda: stat_of(pid) == ("Z", me), 5, "child did not wait to be reaped")
            else:
                wait_for(
                    lambda: stat_of(pid) == ("S", me) or stat_of(pid) == ("R", me),
                    5,
                    "child was not reparented to the supervisor",
                )
                handles["child"] = Handle(pid, me)
            seams.reused = (recipe.pid, pid)

        seams.on_reap, seams.before_scan = on_reap, before_scan
        status = gs.supervise(control, recipe, lambda: None)
        if state["race"] != "reused":
            raise Invalid("the recipe's PID was never reused")
        if mode == "cooperative":
            if not handles["child"].exited():
                return (
                    1,
                    "red: the process given the recipe's freed PID survived the supervisor's return",
                )
            signalled = (
                (root / "child.signal").read_text() if (root / "child.signal").exists() else "none"
            )
            if signalled != "SIGINT":
                return (
                    1,
                    f"red: the process given the recipe's freed PID got {signalled} first, want SIGINT",
                )
        if status != 7:
            return (
                1,
                f"red: the supervisor returned {status}, the reused PID's status, not the recipe's 7",
            )
        return (
            0,
            f"pass: the recipe's 7 stands and the reused PID was treated as its own process ({mode})",
        )
    finally:
        control.close()
        for handle in handles.values():
            handle.kill()
            os.close(handle.fd)
        if recipe.returncode is None and not state["recipe_reaped"]:
            try:
                recipe.kill()
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if os.waitpid(-1, os.WNOHANG)[0] == 0:
                    time.sleep(0.01)
            except ChildProcessError:
                break


def main():
    if sys.argv[1:2] == ["fixture"]:
        fixture(*sys.argv[2:5])
        return 0
    scenario, helper = sys.argv[1], sys.argv[2]
    root = Path(tempfile.mkdtemp(prefix="gate-stop-race-"))
    try:
        code, message = run(scenario, helper, root)
    except Invalid as error:
        code, message = 2, f"invalid: {error}"
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(message, flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
