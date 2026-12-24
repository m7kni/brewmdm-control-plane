"""Observe published Apple refs and queue review without changing the served schema."""

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlencode

APPLE = "https://github.com/apple/device-management"
WORKFLOW = "apple-schema-drift.yml"
CHECKPOINT = "apple-schema-observation.json"
SHA = re.compile(r"[0-9a-f]{40}")
REF = re.compile(r"release|seed_[^\s\x00-\x1f\x7f]*", re.ASCII)
SCHEMA_PATHS = ("mdm", "declarative", "other", "examples")
REVIEW_PATHS = (*SCHEMA_PATHS, "CHANGES.md", "README.md")


class UpstreamFailure(RuntimeError):
    pass


def validate_refs(refs):
    if (
        not isinstance(refs, dict)
        or "release" not in refs
        or any(
            not REF.fullmatch(ref) or not isinstance(sha, str) or not SHA.fullmatch(sha)
            for ref, sha in refs.items()
        )
    ):
        raise ValueError("Expected a release SHA and zero or more seed SHAs.")
    return refs


class AppleGit:
    def __init__(self, directory):
        self.directory = directory
        self.env = {
            key: value
            for key, value in os.environ.items()
            if key not in ("GH_TOKEN", "GITHUB_TOKEN")
        }
        self.env["GIT_TERMINAL_PROMPT"] = "0"

    def run(self, operation, *args, allowed=(0,)):
        try:
            result = subprocess.run(
                ["git", "-C", self.directory, *args],
                env=self.env,
                capture_output=True,
                check=False,
                text=True,
                encoding="utf-8",
                errors="surrogateescape",
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            raise UpstreamFailure(f"{operation} timed out") from None
        if result.returncode not in allowed:
            raise UpstreamFailure(f"{operation} failed (git exit {result.returncode})")
        return result

    def fetch(self, remote, previous):
        output = self.run(
            "ref discovery",
            "ls-remote",
            "--heads",
            "--",
            remote,
            "refs/heads/release",
            "refs/heads/seed_*",
        ).stdout
        try:
            current = validate_refs(
                {
                    ref.removeprefix("refs/heads/"): sha
                    for sha, ref in (line.split("\t") for line in output.split("\n") if line)
                }
            )
        except ValueError:
            raise UpstreamFailure("ref discovery returned missing or invalid revisions") from None
        self.run("comparison repository setup", "init", "--bare", "--quiet")
        # Fetch precisely what discovery saw, not branch names that Apple can move in between.
        # History is needed to recognise a seed carried forward into a new branch or release.
        self.run(
            "immutable revision fetch",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            remote,
            *sorted(set(current.values()) | set(previous.values())),
        )
        return current

    def ancestor(self, before, after):
        return (
            self.run(
                "ancestry comparison", "merge-base", "--is-ancestor", before, after, allowed=(0, 1)
            ).returncode
            == 0
        )

    def same_schema(self, before, after):
        return (
            self.run(
                "schema comparison",
                "diff",
                "--quiet",
                "--no-ext-diff",
                "--no-textconv",
                before,
                after,
                "--",
                *SCHEMA_PATHS,
                allowed=(0, 1),
            ).returncode
            == 0
        )

    def files(self, before, after):
        raw = self.run(
            "file comparison",
            "diff",
            "--name-status",
            "--no-renames",
            "-z",
            before,
            after,
            "--",
            *REVIEW_PATHS,
        ).stdout
        parts = raw.split("\0")[:-1]
        return list(zip(parts[::2], parts[1::2], strict=True))


def change_sets(git, previous, current):
    changes = {}
    observations = []
    old_release = previous["release"]
    release = current["release"]
    seeds = {ref: sha for ref, sha in previous.items() if ref != "release"}
    for ref in sorted(previous.keys() - current.keys()):
        observations.append(f"{ref}: retired at {previous[ref]}")

    for ref, after in sorted(current.items()):
        before = previous.get(ref)
        kind = "release" if ref == "release" else "seed"
        if before == after:
            observations.append(f"{ref}: unchanged at {after}")
            continue
        if before is None:
            if after in seeds.values():
                before = after  # Another published seed already identified this revision.
            else:
                # Older seed branches can remain published. Consider previously observed
                # ancestors only if they were not already integrated into release.
                ancestors = {
                    sha
                    for sha in set(seeds.values())
                    if git.ancestor(sha, after) and not git.ancestor(sha, release)
                }
                nearest = {
                    sha
                    for sha in ancestors
                    if not any(sha != other and git.ancestor(sha, other) for other in ancestors)
                }
                before = next(iter(nearest)) if len(nearest) == 1 else release
            observations.append(f"{ref}: published at {after} (baseline {before})")
        else:
            observations.append(f"{ref}: {before} -> {after}")
        changes.setdefault((kind, before, after), []).append(ref)

    promotions = []
    if old_release != release:
        for ref, sha in sorted(seeds.items()):
            if git.ancestor(sha, old_release):
                continue
            if git.ancestor(sha, release):
                evidence = "ancestry"
            elif git.same_schema(sha, release) and not git.same_schema(sha, old_release):
                evidence = "matching schema"
            else:
                continue
            promotions.append((ref, sha, evidence))
            observations.append(f"Promotion: {ref} at {sha} is in release {release} ({evidence}).")
    return observations, changes, promotions


def plain(value):
    # Keep upstream text inside an indented code block and escape control characters.
    return json.dumps(value, ensure_ascii=True)


def queue_review(repository, api, changes, promotions):
    endpoint = f"repos/{repository}/issues"
    if not changes:
        return []
    existing = {}
    for page in api(f"{endpoint}?state=all&per_page=100", "--paginate", "--slurp"):
        for issue in page:
            if (
                "pull_request" not in issue
                and (issue.get("user") or {}).get("login") == "github-actions[bot]"
            ):
                first_line = (issue.get("body") or "").partition("\n")[0]
                existing[first_line] = issue["number"]

    recorded = []
    for (kind, before, after), refs, files in changes:
        marker = f"<!-- apple-schema-drift:{kind}:{before}:{after} -->"
        if marker in existing:
            recorded.append(f"{kind}: #{existing[marker]} (existing)")
            continue
        body = [
            marker,
            "",
            f"Review Apple's {kind} contract changes before changing served eligibility.",
            "",
            f"[Compare the immutable revisions]({APPLE}/compare/{before}..{after}).",
            "",
            "## Acceptance criteria",
            "",
            "- [ ] AC1 Review added, revised and removed schemas and examples at these revisions.",
            "- [ ] AC2 Reconcile documented behaviour changes with the schema and examples.",
            (
                "- [ ] AC3 Keep release and seed contracts separate. "
                "Require build or capability evidence when OS version does not identify the seed."
            ),
            "",
            "Observed refs:",
            "",
            f"    {plain(', '.join(refs))}",
            "",
        ]
        if kind == "release" and promotions:
            body.extend(["Seed revisions promoted to this release:", ""])
            for ref, sha, evidence in promotions:
                body.extend([f"- [Apple seed revision]({APPLE}/tree/{sha}) ({evidence}):", ""])
                body.extend([f"      {plain(ref)}", ""])
        notes = [(status, path) for status, path in files if path in ("CHANGES.md", "README.md")]
        if notes:
            body.extend(["Sources for documented behaviour (review alongside the schemas):", ""])
            for status, path in notes:
                revisions = []
                if status != "A":
                    revisions.append(f"[before]({APPLE}/blob/{before}/{path})")
                if status != "D":
                    revisions.append(f"[after]({APPLE}/blob/{after}/{path})")
                body.append(f"- {path}: {', '.join(revisions)}")
            body.append("")
        body.extend(["Changed files (Git status and path):", ""])
        # Keep the issue useful for large releases without overflowing GitHub's body limit.
        listing = "\n".join(f"    {status} {plain(path)}" for status, path in files)
        if len(listing) > 16000:
            listing = (
                listing[:16000].rsplit("\n", 1)[0]
                + "\n\nSee the immutable comparison for the full list."
            )
        body.append(listing)
        issue = api(
            endpoint,
            "--method",
            "POST",
            payload={
                "title": f"Review Apple {kind} schema drift ({after[:12]})",
                "body": "\n".join(body),
                "labels": ["needs-triage", "area:api"],
            },
        )
        recorded.append(f"{kind}: #{issue['number']} (created)")
    return recorded


def poll(remote, previous, checkpoint, repository, api):
    with tempfile.TemporaryDirectory() as directory:
        git = AppleGit(directory)
        current = git.fetch(remote, validate_refs(previous))
        observations, changes, promotions = change_sets(git, previous, current)
        to_review = []
        for key, refs in changes.items():
            _, before, after = key
            if before != after and (files := git.files(before, after)):
                to_review.append((key, refs, files))
    recorded = queue_review(repository, api, to_review, promotions)
    checkpoint.write_text(json.dumps(current, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    # Never render upstream Markdown or patch content in a privileged job.
    summary = ["## Apple device-management observation", ""]
    summary.extend(f"    {plain(line)}" for line in observations)
    summary.extend(["", "### Review work", ""])
    summary.extend(
        f"- {line}" for line in (recorded or ["No new schema, example or documentation changes."])
    )
    return "\n".join(summary) + "\n"


def gh(*args, payload=None):
    result = subprocess.run(
        ["gh", *args],
        input=json.dumps(payload) if payload is not None else None,
        capture_output=True,
        text=True,
        check=True,
        timeout=90,
    )
    return result.stdout


def gh_api(*args, payload=None):
    if payload is not None:
        args = (*args, "--input", "-")
    return json.loads(gh("api", *args, payload=payload))


def release_pin(path):
    directives = [
        line.split()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.startswith("//go:generate go run ../../../tools/mdmschemagen ")
    ]
    pins = [
        words[index + 1]
        for words in directives
        for index, word in enumerate(words[:-1])
        if word == "-revision"
    ]
    if len(pins) != 1 or not SHA.fullmatch(pins[0]):
        raise ValueError("Expected exactly one immutable release generator revision.")
    return {"release": pins[0]}


def last_observation(repository, branch, run_id, pin):
    # An artifact from a PR (or another workflow) must never feed the write job.
    base = f"repos/{repository}/actions"
    query = urlencode({"branch": branch, "status": "success", "per_page": 100})
    runs = gh_api(f"{base}/workflows/{WORKFLOW}/runs?{query}")["workflow_runs"]
    for run in runs:
        if run["event"] not in ("schedule", "workflow_dispatch") or str(run["id"]) == run_id:
            continue
        run_number = int(run["id"])
        artifacts = gh_api(f"{base}/runs/{run_number}/artifacts?{urlencode({'name': CHECKPOINT})}")[
            "artifacts"
        ]
        if not any(
            artifact["name"] == CHECKPOINT and not artifact["expired"] for artifact in artifacts
        ):
            continue
        with tempfile.TemporaryDirectory() as directory:
            gh(
                "run",
                "download",
                str(run_number),
                "--repo",
                repository,
                "--name",
                CHECKPOINT,
                "--dir",
                directory,
            )
            return validate_refs(
                json.loads((Path(directory) / CHECKPOINT).read_text(encoding="utf-8"))
            )
    return release_pin(pin)


def main():
    repository = os.environ["GITHUB_REPOSITORY"]
    try:
        previous = last_observation(
            repository,
            os.environ["DEFAULT_BRANCH"],
            os.environ["GITHUB_RUN_ID"],
            Path("internal/mdm/schema/generate.go"),
        )
        checkpoint = Path(os.environ["RUNNER_TEMP"], CHECKPOINT)
        summary = poll(f"{APPLE}.git", previous, checkpoint, repository, gh_api)
    except UpstreamFailure as error:
        message = f"Apple upstream observation failed: {error}. No checkpoint was advanced."
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as output:
            print(message, file=output)
        raise SystemExit(message) from None
    except (subprocess.SubprocessError, ValueError, OSError) as error:
        raise SystemExit(
            f"Apple drift workflow failed while accessing state or recording work "
            f"({type(error).__name__}). No checkpoint was published."
        ) from None
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as output:
        output.write(summary)


if __name__ == "__main__":
    main()
