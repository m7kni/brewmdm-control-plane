"""Go -exec for hosted race tests. Retry only a known isolated failure, once."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

# Package, test and diagnostic all have to match. Remove the entry when the
# nested build is gone. A behavioural assertion in this same test still fails.
QUARANTINE = {
    (
        "internal/mirrormaterializer",
        "TestMirrorReportKeepsObjectsReferencedByCurrentRequests",
    ): b"build mirror CLI: signal: killed:",
}


def run(package: str, command: list[str]) -> int:
    if not any(pkg == package for pkg, _ in QUARANTINE):
        os.execv(command[0], command)

    first = subprocess.run(command, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = first.stdout
    sys.stdout.buffer.write(log)
    sys.stdout.flush()
    failed = re.findall(rb"(?m)^\s*--- FAIL: (\S+)", log)
    if first.returncode != 1 or len(failed) != 1 or not log.rstrip().endswith(b"\nFAIL"):
        return first.returncode
    name = failed[0].decode()
    signature = QUARANTINE.get((package, name))
    if not signature or signature not in log or b"WARNING: DATA RACE" in log:
        return 1

    notice = f"Retrying quarantined {package}/{name} once after {signature.decode()}"
    print(notice, flush=True)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as stream:
            print(notice, file=stream)
    # Keep the original binary, race instrumentation and watchdog. A skipped
    # test or an empty selection cannot erase the original failure.
    retry = subprocess.run(
        [*command, "-test.v", f"-test.run=^{name}$"],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    sys.stdout.buffer.write(retry.stdout)
    passed = re.search(rb"(?m)^--- PASS: " + re.escape(failed[0]) + rb" ", retry.stdout)
    return 0 if retry.returncode == 0 and passed else 1


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    sys.exit(run(Path.cwd().relative_to(root).as_posix(), sys.argv[1:]))
