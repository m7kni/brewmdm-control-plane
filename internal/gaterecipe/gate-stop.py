"""Linux gate shutdown. The recipe is launched below a private child subreaper.

A process is owned only by an identity observed when it was adopted: a pidfd
opened while /proc showed it as the child of this supervisor or of an owned
process, and the start time read through that pidfd. A bare PID number never
selects a process to signal or a status to credit, so a number the kernel has
reused cannot be mistaken for the process that used to hold it.
"""

from __future__ import annotations

import ctypes
import os
import select
import signal
import socket
import subprocess
import sys
import time
from collections import defaultdict, deque

GRACE = 60
LIMIT = 90
POLL = 0.1
# One /proc pass can miss a process forked or reparented while it runs, so a
# scan repeats until a pass adopts nothing new and leaves nothing unsettled.
# This caps the passes of one scan and of the final sweep; it is not a time.
PASSES = 64
# The exit status when the final sweep hits that cap while the run would
# otherwise have succeeded: cleanup was not proved, so the gate must fail.
# A run that already failed or was stopped keeps its own status.
UNSETTLED = 1


def proc_stat(pid):
    """Read (PPID, PGID, start time) of a listed process, or None.

    A zombie is listed too: a thread-group leader whose main thread has exited
    shows state Z while its other threads, and its children, live on. Only the
    pidfd decides whether a process has exited.
    """
    try:
        with open(f"/proc/{pid}/stat", "rb") as stat:
            fields = stat.read().rpartition(b") ")[2].split()
        if len(fields) > 19 and fields[0] != b"X":
            return int(fields[1]), int(fields[2]), int(fields[19])
    except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
        pass
    return None


class UnverifiedAdoption(ProcessLookupError):
    """The pidfd did not show exit, but the process's ownership was not proved."""


class Member:
    """One owned process: a pidfd and the identity seen through it."""

    def __init__(self, pid, parent):
        # parent is the owned Member the process was found under, or None for
        # this supervisor.
        self.pid = pid
        fd = os.pidfd_open(pid)
        self.fd: int | None = fd
        try:
            self.exited = select.poll()
            self.exited.register(fd, select.POLLIN)
            stat = proc_stat(pid)
            # The pidfd is still unreadable after the read, so the read was of
            # this process. Its parent is checked after the child's read for
            # the same reason: a parent alive now held its PID at the read.
            if self.exited.poll(0):
                raise ProcessLookupError
            expected_parent = os.getpid() if parent is None else parent.pid
            if (
                stat is None
                or stat[0] != expected_parent
                or (parent is not None and not parent.alive())
            ):
                raise UnverifiedAdoption
        except BaseException:
            self.close()
            raise
        self.start = stat[2]
        self.group = stat[1]
        self.interrupted_at: float | None = None
        self.terminated = False

    def links(self):
        if self.fd is None:
            return None
        stat = proc_stat(self.pid)
        # A pidfd becomes readable on exit. Testing it AFTER the proc read
        # ensures the links were not sampled from a replacement PID.
        if self.exited.poll(0) or stat is None or stat[2] != self.start:
            return None
        return stat

    def alive(self):
        return self.links() is not None

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def send(self, sig):
        if self.fd is None:
            return False
        try:
            signal.pidfd_send_signal(self.fd, sig)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    def stop(self):
        links = self.links()
        if links is None:
            return
        if links[1] != self.group:
            # An observed group change must not carry forward TERM eligibility.
            self.group = links[1]
            self.interrupted_at = None
            self.terminated = False
        if self.interrupted_at is None:
            if self.send(signal.SIGINT):
                self.interrupted_at = time.monotonic()
        elif not self.terminated and time.monotonic() - self.interrupted_at >= GRACE:
            self.terminated = self.send(signal.SIGTERM)


def scan_pass(owned, failed):
    """Adopt what one /proc pass shows. Returns (adopted, unsettled).

    failed holds the (PID, start time) of candidates that were gone when the
    previous pass tried to adopt them. A first disappearance needs another
    pass to see any children reparented after the snapshot. A repeated
    disappearance does not. If exit was not established, the candidate may
    still be alive and the pass is unsettled, including on repeat failures.
    """
    for pid, member in list(owned.items()):
        if not member.alive():
            member.close()
            del owned[pid]

    children = defaultdict(list)
    with os.scandir("/proc") as processes:
        for process in processes:
            if process.name.isdecimal():
                pid = int(process.name)
                stat = proc_stat(pid)
                if stat is not None:
                    children[stat[0]].append((pid, stat[2]))

    adopted = unsettled = False
    failures = set()
    # Adopted orphans arrive as direct children. Previously verified members
    # also stay roots for discovery, even if the PPID in the snapshot changed.
    pending = deque([None, *owned.values()])
    while pending:
        parent = pending.popleft()
        found = children[os.getpid() if parent is None else parent.pid]
        if parent is not None and not parent.alive():
            # Exited during the pass: its children are being reparented, and
            # the next pass finds them under their new parent.
            unsettled = unsettled or bool(found)
            continue
        for pid, start in found:
            current = owned.get(pid)
            if current is not None:
                if current.alive():
                    continue
                current.close()
                del owned[pid]
            try:
                member = Member(pid, parent)
            except (UnverifiedAdoption, PermissionError):
                # An unreadable or unavailable pidfd does not prove exit.
                unsettled = True
                continue
            except (FileNotFoundError, ProcessLookupError):
                failures.add((pid, start))
                continue
            owned[pid] = member
            adopted = True
            pending.append(member)
    unsettled = unsettled or bool(failures - failed)
    failed.clear()
    failed.update(failures)
    return adopted, unsettled


def collect(owned, failed, until=None):
    """Repeat passes until one is settled. Returns False if it never was."""
    for _ in range(PASSES):
        if until is not None and time.monotonic() >= until:
            return False
        adopted, unsettled = scan_pass(owned, failed)
        if not adopted and not unsettled:
            return True
    return False


def final_sweep(owned, failed, shell):
    """KILL every owned identity, repeating until a settled pass finds none new."""
    # Members, not PID numbers: a reused number is a new Member.
    killed = set()
    for _ in range(PASSES):
        adopted, unsettled = scan_pass(owned, failed)
        fresh = [m for m in reversed(list(owned.values())) if m not in killed and m is not shell]
        if shell is not None and shell.fd is not None and shell not in killed:
            fresh.append(shell)
        for member in fresh:
            if member.interrupted_at is None:
                member.send(signal.SIGINT)
            member.send(signal.SIGKILL)
            killed.add(member)
        # A KILLed process can no longer fork, and any child it forked before
        # the KILL is already visible to the next pass.
        if not adopted and not unsettled and not fresh:
            return True
    print("gate stop: owned processes were still appearing after the final sweep", file=sys.stderr)
    return False


class Recipe:
    """The recipe shell's exit status, credited once."""

    def __init__(self, process):
        self.process = process
        self.pid = process.pid
        self.status: int | None = None


def reap(recipe):
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return
        # Until the recipe is reaped its PID cannot be reused, so the first
        # report for that number is the recipe. Afterwards the number belongs
        # to some other process, whose exit is never credited to the recipe.
        if pid == recipe.pid and recipe.status is None:
            recipe.status = os.waitstatus_to_exitcode(status)
            recipe.process.returncode = recipe.status


def supervise(control, process, external_stop):
    recipe = Recipe(process)
    owned = {}
    try:
        # Our own unreaped child: its PID is stable until reap() collects it.
        shell = Member(recipe.pid, None)
        owned[recipe.pid] = shell
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        shell = None
    failed = set()
    deadline = None
    request = bytearray()
    requested_status = None
    acknowledged = False
    empty = False
    while True:
        reap(recipe)
        if (
            requested_status is None
            and select.select([control], [], [], POLL if deadline is None else 0)[0]
        ):
            data = control.recv(1024)
            request.extend(data)
            if b"\n" in request:
                requested_status = int(request.split(b"\n", 1)[0])
            if not data:
                # A closed socket is always readable; let waitpid see the exit.
                time.sleep(POLL)
        if deadline is None:
            start = external_stop()
            if start is None and (requested_status is not None or recipe.status is not None):
                start = time.monotonic()
            if start is None:
                continue
            deadline = start + LIMIT

        settled = collect(owned, failed, until=deadline)
        if time.monotonic() >= deadline:
            # Do not wait on a survivor or on the log dump after the final sweep.
            # The shell's committed status survives KILL if it requested the stop.
            swept = final_sweep(owned, failed, shell)
            reap(recipe)
            for member in owned.values():
                member.close()
            if requested_status is not None and (requested_status or external_stop() is None):
                status = requested_status
            elif recipe.status is None or external_stop() is not None:
                status = 143
            else:
                status = recipe.status if recipe.status >= 0 else 128 - recipe.status
            return status if swept or status else UNSETTLED
        targets = [m for m in reversed(list(owned.values())) if m is not shell]
        if not acknowledged or recipe.status is not None:
            # Each member gets its own INT and at least a full minute before
            # TERM. Joining a group late never inherits an older INT timestamp.
            # No numeric group broadcast, even to a group shared with our jobs.
            for member in targets:
                member.stop()
            if shell is not None and external_stop() is not None and requested_status is None:
                shell.stop()
            # Only a settled pass proves nothing owned is left, and the check
            # still waits for a second empty round.
            if not targets and settled and empty:
                status = recipe.status
                if status is not None:
                    break
                if requested_status is not None:
                    acknowledged = True
                    try:
                        control.sendall(b"D\n")
                    except BrokenPipeError:
                        pass
            empty = not targets and settled
        time.sleep(max(0, min(POLL, deadline - time.monotonic())))

    for member in owned.values():
        member.close()
    if external_stop() is not None:
        return requested_status if requested_status is not None and requested_status else 143
    return status if status >= 0 else 128 - status


def main():
    first_signal = None

    def interrupt(_sig, _frame):
        nonlocal first_signal
        if first_signal is None:
            first_signal = time.monotonic()

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)

    # Refuse unsupported Linux runners before launching work. No numeric kill
    # fallback: a stale or mixed group is not proof that we own its members.
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int,) + (ctypes.c_ulong,) * 4
    if prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    fd = os.pidfd_open(os.getpid())
    try:
        signal.pidfd_send_signal(fd, 0)
    finally:
        os.close(fd)
    links = proc_stat(os.getpid())
    if os.readlink("/proc/self") != str(os.getpid()) or links is None or links[0] != os.getppid():
        raise RuntimeError("/proc does not match the gate PID namespace")
    if first_signal is not None:
        return 143

    control, child = socket.socketpair()
    with control:
        with child:
            env = dict(os.environ, BREWMDM_GATE_STOP_FD=str(child.fileno()))
            # A terminal cancellation reaches the supervisor, not the newly
            # launched session. Only the supervisor chooses worker signals.
            recipe = subprocess.Popen(
                ["bash", *sys.argv[1:]],
                env=env,
                pass_fds=(child.fileno(),),
                start_new_session=True,
            )
        return supervise(control, recipe, lambda: first_signal)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AttributeError, OSError, RuntimeError, ValueError) as error:
        print(f"gate stop: {error}", file=sys.stderr)
        sys.exit(1)
