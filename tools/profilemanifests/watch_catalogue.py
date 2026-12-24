"""Detect ProfileManifests changes and queue review without adopting them."""

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from generate_catalogue import SOURCE, revision, source_pin

UPSTREAM = "https://github.com/ProfileManifests/ProfileManifests"
REVIEW_PATHS = (
    "Manifests/ManagedPreferencesApplications",
    "ACKNOWLEDGEMENTS.md",
    "COPYING",
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "NOTICE",
    "NOTICE.md",
)


def git(directory: str, *args: str) -> bytes:
    # The upstream fetch must not use a repository token, credential helper,
    # ambient Git configuration, or a working-tree checkout of upstream data.
    result = subprocess.run(
        ["git", "-C", directory, *args],
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
        },
        capture_output=True,
        check=False,
        timeout=90,
    )
    if result.returncode != 0:
        raise ValueError(f"Upstream Git {args[0]} failed (exit {result.returncode}).")
    return result.stdout


def observe(remote: str, before: str) -> tuple[str, str] | None:
    """Return the observed revision and reviewed-path fingerprint if they differ from the pin."""
    before = revision(before)
    with tempfile.TemporaryDirectory() as directory:
        raw = git(directory, "ls-remote", "--exit-code", "--", remote, "HEAD")
        head, separator, ref = raw.decode("ascii").rstrip("\n").partition("\t")
        if not separator or ref != "HEAD":
            raise ValueError("Upstream did not advertise one default-branch HEAD.")
        after = revision(head)
        if before == after:
            return None
        git(directory, "init", "--bare", "--quiet")
        git(
            directory,
            "fetch",
            "--quiet",
            "--depth=1",
            "--filter=blob:none",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            remote,
            before,
            after,
        )
        previous = git(directory, "ls-tree", "-z", before, "--", *REVIEW_PATHS)
        current = git(directory, "ls-tree", "-z", after, "--", *REVIEW_PATHS)
        if previous == current:
            return None
        # Deduplicate the same reviewed tree even when subsequent commits
        # touch other paths.
        return after, hashlib.sha256(current).hexdigest()


def github_api(*args: str, payload: dict | None = None):
    result = subprocess.run(
        ["gh", "api", *args, *(["--input", "-"] if payload is not None else [])],
        input=None if payload is None else json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
        timeout=90,
    )
    return json.loads(result.stdout)


def queue_review(repository: str, before: str, after: str, fingerprint: str, api) -> str:
    before, after = revision(before), revision(after)
    if before == after or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("Invalid drift observation.")
    marker = f"<!-- profilemanifests-drift:{before}:{fingerprint} -->"
    endpoint = f"repos/{repository}/issues"
    for page in api(f"{endpoint}?state=all&per_page=100", "--paginate", "--slurp"):
        for issue in page:
            if (
                "pull_request" not in issue
                and (issue.get("user") or {}).get("login") == "github-actions[bot]"
                and (issue.get("body") or "").partition("\n")[0] == marker
            ):
                return f"Review issue #{int(issue['number'])} already exists."
    issue = api(
        endpoint,
        "--method",
        "POST",
        payload={
            "title": f"Review ProfileManifests catalogue drift ({after[:12]})",
            "body": "\n".join(
                [
                    marker,
                    "",
                    "The upstream application manifests or notices differ from the vendored pin.",
                    f"[Compare the immutable revisions]({UPSTREAM}/compare/{before}..{after}).",
                    "",
                    "## Acceptance criteria",
                    "",
                    "- [ ] AC1 Review added, changed and removed preference manifests and notices.",
                    "- [ ] AC2 Keep Apple precedence and repository naming and privacy rules.",
                    "- [ ] AC3 Re-apply every key in local-additions.json that upstream still lacks.",
                    "- [ ] AC4 If adopting, regenerate and verify the catalogue in a pull request.",
                    "",
                    "This observation does not change the pin or the served catalogue.",
                ]
            ),
            "labels": ["needs-triage", "area:api"],
        },
    )
    return f"Queued review issue #{int(issue['number'])}."


def main() -> None:
    mode = os.environ["PROFILEMANIFESTS_DRIFT_MODE"]
    try:
        before = source_pin(SOURCE)
        if mode == "observe":
            result = observe(f"{UPSTREAM}.git", before)
            if result is None:
                print("No ProfileManifests catalogue or notice drift.")
                return
            after, fingerprint = result
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                print(f"revision={after}\nfingerprint={fingerprint}", file=output)
            print("ProfileManifests catalogue drift observed. Adoption requires review.")
        elif mode == "review":
            print(
                queue_review(
                    os.environ["GITHUB_REPOSITORY"],
                    before,
                    os.environ["OBSERVED_REVISION"],
                    os.environ["OBSERVED_FINGERPRINT"],
                    github_api,
                )
            )
        else:
            raise ValueError("Unknown workflow mode.")
    except (KeyError, OSError, subprocess.SubprocessError, ValueError) as error:
        # Do not render remote-controlled Git or API output in Actions logs.
        raise SystemExit(f"ProfileManifests {mode} failed ({type(error).__name__}).") from None


if __name__ == "__main__":
    main()
