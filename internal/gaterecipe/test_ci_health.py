"""Exercise the gate's process boundaries with disposable test binaries and GitHub."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from internal.gaterecipe import loop_renovate

TEST = "TestMirrorReportKeepsObjectsReferencedByCurrentRequests"
FAILED = f"--- FAIL: {TEST} (60.00s)\n    retention_test.go:88: build mirror CLI: signal: killed:"


class Quarantine(unittest.TestCase):
    def test_rerun_only_a_single_known_failure(self) -> None:
        helper = Path(__file__).with_name("quarantine.py").resolve()
        for failure, second, success in [
            (FAILED, "pass", True),
            (FAILED, "fail", False),
            (FAILED, "skip", False),
            (FAILED + "\n--- FAIL: TestOther (1.00s)", "", False),
            (FAILED.replace("signal: killed", "bad binary"), "", False),
            (FAILED + "\nWARNING: DATA RACE", "", False),
        ]:
            with self.subTest(failure=failure, second=second), TemporaryDirectory() as tmp:
                root = Path(tmp)
                pkg = root / "internal/mirrormaterializer"
                pkg.mkdir(parents=True)
                wrapper = root / "internal/gaterecipe/quarantine.py"
                wrapper.parent.mkdir()
                wrapper.write_bytes(helper.read_bytes())
                fake = root / "fake.py"
                fake.write_text(
                    """import os, sys
with open("attempts", "a") as f:
    print(" ".join(sys.argv[1:]), file=f)
if "-test.v" not in sys.argv:
    print(os.environ["FAILURE"])
    print("FAIL")
    sys.exit(1)
print("--- " + os.environ["SECOND"].upper() + ": " + os.environ["NAME"] + " (1.00s)")
sys.exit(int(os.environ["SECOND"] == "fail"))
"""
                )
                result = subprocess.run(
                    [sys.executable, str(wrapper), sys.executable, str(fake), "-test.timeout=15m"],
                    check=False,
                    cwd=pkg,
                    env={"FAILURE": failure, "SECOND": second, "NAME": TEST},
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
                calls = (pkg / "attempts").read_text().splitlines()
                self.assertEqual(len(calls), 2 if second else 1)
                if second:
                    self.assertIn("-test.timeout=15m", calls[-1])
                    self.assertIn(f"-test.run=^{TEST}$", calls[-1])


class Renovate(unittest.TestCase):
    def test_hold_and_restore_original_heads_only(self) -> None:
        def bot(number: int, armed: bool, draft: bool = False) -> dict:
            return {
                "user": {"login": "rknightion-renovate[bot]"},
                "number": number,
                "head": {"repo": {"id": 7}, "sha": f"sha{number}"},
                "base": {"repo": {"id": 7}},
                "draft": draft,
                "auto_merge": {"merge_method": "squash"} if armed else None,
            }

        pulls = [bot(1, True), bot(2, False), bot(3, True), bot(4, False, draft=True)]
        pulls.append({**bot(5, True), "user": {"login": "maintainer"}})
        events: list[tuple[str, ...]] = []
        labels: list[dict] = []

        def github(*args: str) -> str:
            if args[0] == "label":
                if args[1] == "create":
                    labels.append({"name": args[2], "description": args[-1]})
                else:
                    labels.clear()
            elif args[0] == "api":
                if "/pulls?" in args[1]:
                    return json.dumps([pulls])
                if "/labels?" in args[1]:
                    return json.dumps([labels])
                if "/actions/jobs/" in args[1]:
                    held = args[1].endswith("/60")
                    name = "Check Renovate queue ownership" if held else "Failed tests"
                    return json.dumps(
                        {
                            "head_sha": "sha6" if held else "sha7",
                            "steps": [{"name": name, "conclusion": "failure"}],
                        }
                    )
                checks = [
                    {"id": i * 10, "conclusion": "failure"} for i in (6, 7) if f"sha{i}/" in args[1]
                ]
                return json.dumps({"check_runs": checks})
            else:
                events.append(args)
            return ""

        with TemporaryDirectory() as tmp, patch.object(loop_renovate, "gh", github):
            run = Path(tmp) / "run-20260101-1"
            run.mkdir()
            receipt = run / "renovate-held"
            loop_renovate.hold(run, receipt)
            self.assertEqual([e[2] for e in events], ["1", "2", "3"])
            self.assertTrue(all(e[-1] == "--undo" for e in events))
            self.assertTrue(labels)
            with self.assertRaises(SystemExit):
                loop_renovate.release(run.parent, receipt)
            self.assertTrue(labels)
            for pr in pulls[:3]:
                pr.update(draft=True, auto_merge=None)
            pulls[2]["head"]["sha"] = "moved"
            pulls.extend([bot(6, True), bot(7, True)])
            events.clear()
            loop_renovate.release(run, receipt)
            self.assertFalse(labels)
            self.assertEqual([e[2] for e in events if e[1] == "ready"], ["1", "2", "3"])
            self.assertEqual(
                [e for e in events if e[1] == "merge"],
                [("pr", "merge", "1", "--auto", "--squash", "--match-head-commit", "sha1")],
            )
            self.assertEqual(
                [e for e in events if e[0] == "run"], [("run", "rerun", "--job", "60")]
            )
