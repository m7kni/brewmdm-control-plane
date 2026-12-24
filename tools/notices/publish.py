"""Commit regenerated third-party notices to a Renovate branch.

The renovate-notices workflow runs this from the base branch, in a job that runs no
code from the pull request. It takes only the two notices files from the generating
job, and GitHub refuses the commit if the branch has moved.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

FILES = ("go-notices.txt", "npm-notices.txt")
# The committed files are well under this.
LIMIT = 4 * 1024 * 1024
HEADLINE = "chore(deps): regenerate third-party notices"
MUTATION = """mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}"""


def additions(directory: Path) -> list[dict[str, str]]:
    """Return the file changes, refusing anything but the two notices files."""
    names = sorted(path.name for path in directory.iterdir())
    if names != sorted(FILES):
        sys.exit(f"expected {', '.join(FILES)}, got: {', '.join(names) or 'nothing'}")
    changes = []
    for name in FILES:
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
            sys.exit(f"{name} is not a plain file within the size limit")
        contents = base64.b64encode(path.read_bytes()).decode("ascii")
        changes.append({"path": f"web/third-party/{name}", "contents": contents})
    return changes


def commit_input(repository: str, branch: str, head: str, directory: Path) -> dict[str, Any]:
    if not branch.startswith("renovate/"):
        sys.exit(f"{branch} is not a Renovate branch")
    return {
        "branch": {"repositoryNameWithOwner": repository, "branchName": branch},
        "expectedHeadOid": head,
        "message": {"headline": HEADLINE},
        "fileChanges": {"additions": additions(directory)},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--branch", required=True)
    parser.add_argument("--head", required=True, help="the commit the files were generated from")
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--dry-run", action="store_true", help="print the commit, send nothing")
    arguments = parser.parse_args()
    change = commit_input(
        arguments.repository, arguments.branch, arguments.head, arguments.directory
    )
    if arguments.dry_run:
        for addition in change["fileChanges"]["additions"]:
            size = len(base64.b64decode(addition["contents"]))
            addition["contents"] = f"<{size} bytes>"
        print(json.dumps(change, indent=2))
        return
    request = urllib.request.Request(
        "https://api.github.com/graphql",
        data=json.dumps({"query": MUTATION, "variables": {"input": change}}).encode(),
        headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        reply = json.load(response)
    if reply.get("errors"):
        sys.exit("; ".join(error["message"] for error in reply["errors"]))
    print(f"committed {reply['data']['createCommitOnBranch']['commit']['oid']}")


if __name__ == "__main__":
    main()
