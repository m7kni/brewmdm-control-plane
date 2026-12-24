import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from watch_catalogue import git, observe, queue_review


class DriftTest(unittest.TestCase):
    def setUp(self):
        checkout = tempfile.TemporaryDirectory()
        self.addCleanup(checkout.cleanup)
        self.path = checkout.name
        git(self.path, "init", "--initial-branch=release", "--quiet")
        git(self.path, "config", "uploadpack.allowReachableSHA1InWant", "true")
        self.app = Path(self.path, "Manifests/ManagedPreferencesApplications/org.example.app.plist")
        self.app.parent.mkdir(parents=True)
        self.app.write_text("original app settings", encoding="utf-8")
        self.pin = self.commit()

    def commit(self):
        git(self.path, "add", "--all")
        git(
            self.path,
            "-c",
            "user.name=Catalogue Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "Publish fixture",
        )
        return git(self.path, "rev-parse", "HEAD").decode().strip()

    def test_review_only_on_relevant_tree_changes(self):
        self.assertIsNone(observe(self.path, self.pin))
        unrelated = Path(self.path, "README.md")
        unrelated.write_text("documentation only", encoding="utf-8")
        self.commit()
        self.assertIsNone(observe(self.path, self.pin))

        self.app.write_text("new app settings", encoding="utf-8")
        changed = self.commit()
        first = observe(self.path, self.pin)
        self.assertIsNotNone(first)
        assert first is not None
        self.assertEqual(first[0], changed)
        unrelated.write_text("no new catalogue change", encoding="utf-8")
        amended = self.commit()
        self.assertEqual(observe(self.path, self.pin), (amended, first[1]))

        self.app.unlink()
        removed = self.commit()
        deletion = observe(self.path, self.pin)
        self.assertIsNotNone(deletion)
        assert deletion is not None
        self.assertEqual(deletion[0], removed)
        self.assertNotEqual(deletion[1], first[1])

        Path(self.path, "ACKNOWLEDGEMENTS.md").write_text("Changed notice", encoding="utf-8")
        notice = self.commit()
        change = observe(self.path, removed)
        self.assertIsNotNone(change)
        assert change is not None
        self.assertEqual(change[0], notice)

    def test_review_is_repository_local_and_reuses_a_closed_issue(self):
        self.app.write_text("new app settings", encoding="utf-8")
        self.commit()
        change = observe(self.path, self.pin)
        assert change is not None
        after, fingerprint = change
        repository = "fixture/control-plane"
        list_endpoint = f"repos/{repository}/issues?state=all&per_page=100"
        api = Mock(side_effect=[[[]], {"number": 17}])
        self.assertIn("#17", queue_review(repository, self.pin, after, fingerprint, api))
        self.assertEqual(api.call_count, 2)
        self.assertEqual(api.call_args_list[0].args, (list_endpoint, "--paginate", "--slurp"))
        self.assertEqual(
            api.call_args_list[1].args, (f"repos/{repository}/issues", "--method", "POST")
        )
        issue = api.call_args_list[1].kwargs["payload"]
        self.assertIn(f"/compare/{self.pin}..{after}", issue["body"])
        self.assertIn("in a pull request", issue["body"])
        self.assertEqual(issue["labels"], ["needs-triage", "area:api"])
        existing = dict(issue, number=17, state="closed", user={"login": "github-actions[bot]"})
        api.reset_mock(side_effect=True)
        api.return_value = [[], [existing]]
        self.assertIn("already exists", queue_review(repository, self.pin, after, fingerprint, api))
        api.assert_called_once_with(list_endpoint, "--paginate", "--slurp")

    def test_refuses_unvalidated_revision_before_touching_issues(self):
        api = Mock()
        with self.assertRaisesRegex(ValueError, "immutable Git revision"):
            queue_review("fixture/control-plane", self.pin, "refs/heads/main", "0" * 64, api)
        api.assert_not_called()
