"""Root-only proof: run on a disposable Linux gate with the protocol prepared."""

import os
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

FAIL = "FAIL\tstub/closed-stderr"


def wait_for(predicate, seconds, failure):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError(failure)


def containers(root):
    session = root / "session"
    if not session.is_file() or not session.read_text():
        return []
    return subprocess.check_output(
        [
            "docker",
            "ps",
            "-aq",
            "--no-trunc",
            "--filter",
            "label=org.testcontainers.sessionId=" + session.read_text(),
        ],
        text=True,
        timeout=10,
    ).splitlines()


def stub_go(args, root):
    if args[:1] == ["list"]:
        print("stub/closed-stderr")
        return 0
    if args[:2] != ["test", "stub/closed-stderr"]:
        raise RuntimeError("unexpected recipe test invocation")
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb", buffering=0) as output:
        try:
            binary = subprocess.Popen(
                [root / "child.test", "-test.run=^TestInterruptedPostgres$", "-test.timeout=15m"],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=writer,
            )
        finally:
            os.close(writer)

        def ready():
            if binary.poll() is not None:
                raise RuntimeError("testdb child exited before readiness")
            if select.select([output], [], [], 0.05)[0]:
                output.read(65536)  # Drain startup only; never retain its output.
            return (root / "ready").is_file()

        wait_for(ready, 180, "PostgreSQL startup did not finish")
    # The sole reader has closed, but the child's real TestMain is still running.
    (root / "read-end-closed").touch()
    wait_for(lambda: (root / "epipe").is_file(), 5, "closed stderr did not produce EPIPE")
    owned = containers(root)
    if len(owned) != 1:
        raise RuntimeError("could not identify exactly one live fixture container")
    (root / "container").write_text(owned[0])
    print(FAIL, flush=True)
    return 1


def prove(root):
    env = dict(os.environ, GATESTOP_DB_DIR=str(root), TESTCONTAINERS_RYUK_DISABLED="true")
    subprocess.run(
        [
            "go",
            "test",
            "-race",
            "-c",
            "-o",
            root / "child.test",
            "./internal/gaterecipe/testdata/stoppostgres",
        ],
        env=env,
        check=True,
        timeout=240,
    )
    # Only the nested just invocation declines inherited tags; the child retains
    # the command's race compilation and 15-minute package watchdog.
    env.pop("GOFLAGS", None)
    env.pop("GATE_GO_PACKAGES_FILE", None)
    env.update(
        PATH=f"{root}:{os.environ['PATH']}",
        GATESTOP_DB_DRIVER=str(Path(__file__).resolve()),
        GATE_FAIL_FAST="1",
    )
    go = root / "go"
    go.write_text('#!/usr/bin/env bash\nexec python3 "$GATESTOP_DB_DRIVER" stub "$@"\n')
    go.chmod(0o700)
    try:
        result = subprocess.run(
            ["just", "--no-deps", "test-go"],
            check=False,
            env=env,
            text=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=300,
        )
        print(result.stdout, end="")
        print(result.stderr, file=sys.stderr, end="")
        if (
            result.returncode != 1
            or FAIL not in result.stdout
            or not (root / "container").is_file()
        ):
            raise RuntimeError(
                "fixture did not reach a streamed failure with a real container and closed stderr"
            )
        if (root / "container").read_text() in containers(root):
            raise RuntimeError("red: PostgreSQL still exists after the interrupted gate returned")
        print(
            "green: closed stderr returned EPIPE; the interrupted testdb binary removed its PostgreSQL container"
        )
    finally:
        # Let the fixture return normally on red, only after reading the verdict.
        # The unique testcontainers session scopes the cleanup witness.
        (root / "abort").touch()
        wait_for(
            lambda: not containers(root),
            75,
            "fixture PostgreSQL still exists after emergency cleanup",
        )


if __name__ == "__main__":
    if not os.environ.get("GR_RUN_ID"):
        sys.exit("run this proof only in the disposable gate runner")
    if sys.argv[1:2] == ["stub"]:
        sys.exit(stub_go(sys.argv[2:], Path(os.environ["GATESTOP_DB_DIR"])))
    with tempfile.TemporaryDirectory(prefix="gate-stop-postgres-") as temp:
        prove(Path(temp))
