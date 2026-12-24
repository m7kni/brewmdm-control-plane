import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import watch


class TrackerAPI:
    """A repository-local issue endpoint, including closed issues."""

    def __init__(self):
        self.issues = []
        self.repo = "fixture/control-plane"

    def __call__(self, *args, payload=None):
        if args == (f"repos/{self.repo}/issues?state=all&per_page=100", "--paginate", "--slurp"):
            return [[], list(self.issues)]  # The match may not be on the first page.
        if args == (f"repos/{self.repo}/issues", "--method", "POST"):
            if payload is None:
                raise TypeError("POST requires a payload")
            issue = {
                **payload,
                "number": len(self.issues) + 1,
                "user": {"login": "github-actions[bot]"},
                "state": "open",
            }
            self.issues.append(issue)
            return issue
        raise AssertionError(args)


class DriftTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.upstream = self.root / "upstream"
        self.upstream.mkdir()
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        }
        self.git("init", "--initial-branch=release")
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")
        self.release = self.commit({"declarative/payload.yaml": "release", "CHANGES.md": "release"})
        self.git("switch", "-c", "seed_fixture1")
        self.seed = self.commit({"declarative/payload.yaml": "seed 1"})
        self.previous = {"release": self.release, "seed_fixture1": self.seed}
        self.state = self.root / "next.json"
        self.tracker = TrackerAPI()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", self.upstream, *args],
            env=self.env,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        ).strip()

    def commit(self, files):
        for filename, content in files.items():
            path = self.upstream / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                path.unlink()
            else:
                path.write_text(content + "\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "Fixture publication")
        return self.git("rev-parse", "HEAD")

    def poll(self, previous=None):
        return watch.poll(
            str(self.upstream),
            self.previous if previous is None else previous,
            self.state,
            self.tracker.repo,
            self.tracker,
        )

    def test_seed_only_movement_queues_actionable_work_once(self):
        self.tracker.issues.append({"number": 1, "body": None, "user": {"login": "fixture"}})
        tip = self.commit(
            {
                "declarative/payload.yaml": None,
                "declarative/examples/fixture.json": "changed example",
                "CHANGES.md": "changed behaviour",
            }
        )
        summary = self.poll()
        self.assertIn(f"seed_fixture1: {self.seed} -> {tip}", summary)
        item = self.tracker.issues[1]
        self.assertEqual(item["title"], f"Review Apple seed schema drift ({tip[:12]})")
        self.assertCountEqual(item.get("labels", []), ["needs-triage", "area:api"])
        self.assertIn(f"/compare/{self.seed}..{tip}", item["body"])
        self.assertRegex(
            item["body"],
            r"\n## Acceptance criteria\n\n"
            r"- \[ \] AC1 \S[^\n]*\n- \[ \] AC2 \S[^\n]*\n- \[ \] AC3 \S[^\n]*\n\n",
        )
        for path in ("declarative/payload.yaml", "declarative/examples/fixture.json", "CHANGES.md"):
            self.assertIn(path, item["body"])
        self.assertIn('D "declarative/payload.yaml"', item["body"])
        self.assertIn("eligibility", item["body"])
        self.assertEqual(
            json.loads(self.state.read_text()), {**self.previous, "seed_fixture1": tip}
        )
        # A run interrupted after delivery but before saving state must also reuse closed work.
        item["state"] = "closed"
        self.assertIn("#2 (existing)", self.poll())
        self.assertEqual(self.tracker.issues[1:], [item])
        self.assertIn("unchanged", self.poll(json.loads(self.state.read_text())))
        self.assertEqual(self.tracker.issues[1:], [item])

    def test_release_only_movement(self):
        self.git("switch", "release")
        tip = self.commit({"mdm/example.yaml": "release change"})
        self.poll()
        self.assertEqual(
            [issue["title"] for issue in self.tracker.issues],
            [f"Review Apple release schema drift ({tip[:12]})"],
        )
        self.assertIn(f"/compare/{self.release}..{tip}", self.tracker.issues[0]["body"])

    def test_simultaneous_changes_are_independent(self):
        seed_tip = self.commit({"declarative/payload.yaml": "next seed"})
        self.git("switch", "release")
        release_tip = self.commit({"other/skipkeys.yaml": "release change"})
        self.poll()
        self.assertEqual(
            [issue["title"] for issue in self.tracker.issues],
            [
                f"Review Apple release schema drift ({release_tip[:12]})",
                f"Review Apple seed schema drift ({seed_tip[:12]})",
            ],
        )
        self.assertIn(f"/compare/{self.seed}..{seed_tip}", self.tracker.issues[1]["body"])

    def test_seed_branch_rollover_retains_lineage(self):
        self.git("branch", "-m", "seed_fixture2")
        tip = self.commit({"declarative/payload.yaml": "next seed branch"})
        summary = self.poll()
        self.assertIn(f"seed_fixture1: retired at {self.seed}", summary)
        self.assertIn(f"seed_fixture2: published at {tip}", summary)
        self.assertIn(f"/compare/{self.seed}..{tip}", self.tracker.issues[0]["body"])
        self.assertEqual(
            json.loads(self.state.read_text()), {"release": self.release, "seed_fixture2": tip}
        )

    def test_overlapping_seed_rollover_uses_latest_published_ancestor(self):
        self.git("switch", "-c", "seed_fixture2")
        second = self.commit({"declarative/examples/second.json": "already reviewed"})
        self.git("switch", "-c", "seed_fixture3")
        third = self.commit({"CHANGES.md": "new behaviour"})
        previous = {**self.previous, "seed_fixture2": second}

        summary = self.poll(previous)

        self.assertIn(f"seed_fixture2: unchanged at {second}", summary)
        self.assertIn(f"seed_fixture3: published at {third} (baseline {second})", summary)
        self.assertEqual(len(self.tracker.issues), 1)
        body = self.tracker.issues[0]["body"]
        self.assertIn(f"/compare/{second}..{third}", body)
        self.assertIn('M "CHANGES.md"', body)
        self.assertIn(f"/blob/{second}/CHANGES.md", body)
        self.assertIn(f"/blob/{third}/CHANGES.md", body)
        self.assertNotIn("declarative/examples/second.json", body)
        self.assertNotIn("declarative/payload.yaml", body)
        self.assertEqual(json.loads(self.state.read_text()), {**previous, "seed_fixture3": third})

    def test_squashed_promotion_queues_release_work_not_seed_work(self):
        self.git("switch", "release")
        tip = self.commit({"declarative/payload.yaml": "seed 1", "CHANGES.md": "promoted"})
        self.git("branch", "-D", "seed_fixture1")
        summary = self.poll()
        self.assertIn(f"Promotion: seed_fixture1 at {self.seed}", summary)
        self.assertEqual(
            [issue["title"] for issue in self.tracker.issues],
            [f"Review Apple release schema drift ({tip[:12]})"],
        )
        body = self.tracker.issues[0]["body"]
        self.assertIn(f"/compare/{self.release}..{tip}", body)
        self.assertIn(f"/tree/{self.seed}", body)
        self.assertIn("seed_fixture1", body)
        self.assertIn("matching schema", body)

    def test_alias_seed_heads_share_work(self):
        self.git("branch", "seed_alias")
        self.git("switch", "release")
        summary = self.poll({"release": self.release})
        self.assertIn("seed_fixture1: published", summary)
        self.assertIn("seed_alias: published", summary)
        self.assertEqual(
            [issue["title"] for issue in self.tracker.issues],
            [f"Review Apple seed schema drift ({self.seed[:12]})"],
        )
        self.assertIn("seed_alias, seed_fixture1", self.tracker.issues[0]["body"])

    def test_failed_fetch_does_not_advance_checkpoint_or_queue_work(self):
        self.git("switch", "release")
        self.git("branch", "-D", "seed_fixture1")
        # A ref listing can succeed even when an immutable revision cannot be obtained.
        missing = "1" * 40
        with self.assertRaisesRegex(watch.UpstreamFailure, "fetch"):
            self.poll({"release": self.release, "seed_fixture1": missing})
        self.assertFalse(self.state.exists())
        self.assertEqual(self.tracker.issues, [])


class ObservationTest(unittest.TestCase):
    def test_main_distinguishes_discovery_failure_from_unchanged(self):
        release = "1" * 40
        previous = {"release": release}
        unchanged = [(0, f"{release}\trefs/heads/release\n"), (0, ""), (0, "")]
        for discovery_fails, git_results in ((True, [(128, "")]), (False, unchanged)):
            with (
                self.subTest(discovery_fails=discovery_fails),
                tempfile.TemporaryDirectory() as directory,
            ):
                summary = Path(directory, "summary")
                checkpoint = Path(directory, watch.CHECKPOINT)
                env = {
                    "GITHUB_REPOSITORY": "fixture/control-plane",
                    "DEFAULT_BRANCH": "main",
                    "GITHUB_RUN_ID": "4",
                    "RUNNER_TEMP": directory,
                    "GITHUB_STEP_SUMMARY": str(summary),
                }
                results = [
                    subprocess.CompletedProcess([], code, stdout, "")
                    for code, stdout in git_results
                ]
                with (
                    patch.dict(os.environ, env, clear=True),
                    patch.object(watch, "last_observation", return_value=previous),
                    patch.object(watch.subprocess, "run", side_effect=results) as git,
                    patch.object(watch, "gh_api") as api,
                ):
                    if discovery_fails:
                        with self.assertRaises(SystemExit) as failure:
                            watch.main()
                        message = failure.exception.code
                        if not isinstance(message, str):
                            self.fail("expected discovery failure to exit with a message")
                        self.assertIn("ref discovery failed", message)
                        self.assertIn("No checkpoint was advanced", message)
                        self.assertEqual(summary.read_text(encoding="utf-8"), message + "\n")
                        self.assertFalse(checkpoint.exists())
                        git.assert_called_once()
                        self.assertIn("ls-remote", git.call_args.args[0])
                    else:
                        self.assertIsNone(watch.main())
                        output = summary.read_text(encoding="utf-8")
                        self.assertIn(f"release: unchanged at {release}", output)
                        self.assertIn("No new schema, example or documentation changes", output)
                        self.assertEqual(
                            json.loads(checkpoint.read_text(encoding="utf-8")), previous
                        )
                    api.assert_not_called()

    def test_checkpoint_comes_only_from_an_earlier_default_branch_observation(self):
        repo = "fixture/control-plane"
        endpoint = f"repos/{repo}/actions"
        previous = {"release": "1" * 40, "seed_fixture": "2" * 40}

        def api(*args):
            if args == (
                f"{endpoint}/workflows/{watch.WORKFLOW}/runs?branch=main&status=success&per_page=100",
            ):
                return {
                    "workflow_runs": [
                        {"id": 5, "event": "pull_request"},
                        {"id": 4, "event": "workflow_dispatch"},
                        {"id": 3, "event": "schedule"},
                    ]
                }
            if args == (f"{endpoint}/runs/3/artifacts?name={watch.CHECKPOINT}",):
                return {"artifacts": [{"name": watch.CHECKPOINT, "expired": False}]}
            self.fail(f"Unexpected API call: {args}")

        def download(*args):
            self.assertEqual(
                args[:-1],
                ("run", "download", "3", "--repo", repo, "--name", watch.CHECKPOINT, "--dir"),
            )
            Path(args[-1], watch.CHECKPOINT).write_text(json.dumps(previous), encoding="utf-8")

        with (
            patch.object(watch, "gh_api", side_effect=api),
            patch.object(watch, "gh", side_effect=download),
        ):
            self.assertEqual(watch.last_observation(repo, "main", "4", Path("unused")), previous)


if __name__ == "__main__":
    unittest.main()
