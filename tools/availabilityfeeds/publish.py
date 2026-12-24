"""Open the pull request that carries a refreshed availability registry.

The availability-index workflow runs this in a job that runs nothing else from the
repository. It takes only the two registry files from the generating job. A refresh
pull request that is still open is left alone, so nobody's review is overtaken.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

FILES = ("registry.v1", "registry.v1.sha256")
TARGET = "internal/availabilityindex/embedded"
BRANCH = "availability-index/refresh"
TITLE = "chore(availability): refresh the built-in availability list"
LIMITS = "internal/availabilityindex/availability-index-limits.v1.json"
MUTATION = """mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}"""


def read(directory: Path) -> tuple[dict[str, Any], dict[str, str]]:
    """Return a registry's manifest and its entries, refusing one that is not whole."""
    names = sorted(path.name for path in directory.iterdir() if path.suffix != ".go")
    if names != sorted(FILES):
        sys.exit(f"expected {', '.join(FILES)}, got: {', '.join(names) or 'nothing'}")
    limit = json.loads(Path(LIMITS).read_text(encoding="utf-8"))["maxPayloadBytes"]
    for name in FILES:
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            sys.exit(f"{name} is not a plain file within the size limit")
    payload = (directory / FILES[0]).read_bytes()
    recorded = (directory / FILES[1]).read_text(encoding="ascii").split()
    if not recorded or recorded[0] != hashlib.sha256(payload).hexdigest():
        sys.exit("the registry does not match its digest")
    manifest, *lines = payload.decode("ascii").splitlines()
    entries = {}
    for line in lines:
        kind, identity, masks = line.split("\t", 2)
        entries[f"{kind} {identity}"] = masks
    return json.loads(manifest), entries


def body(before: Path, after: Path) -> str:
    _, old = read(before)
    manifest, new = read(after)
    # A feed that lost much of its content is a fault upstream or here, not a refresh.
    if len(new) < len(old) * 0.9:
        sys.exit(f"the new list has {len(new)} packages and the old one {len(old)}")
    changed = sum(1 for name in new.keys() & old.keys() if new[name] != old[name])
    counts = (
        f"The list now holds {len(new)} packages: {len(new.keys() - old.keys())} added, "
        f"{len(old.keys() - new.keys())} removed, {changed} with a different answer. "
        f"It describes the upstream feeds as of {manifest['sourceAsOf']}."
    )
    return f"""Task: none, scheduled refresh of the built-in availability list

{counts}

`just availability-index-refresh` checked the signature of both feeds against the pinned key and
wrote the two files. Nothing else changes.

Review: none, generated data from signed feeds"""


def call(method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    request = urllib.request.Request(
        os.environ["GITHUB_API_URL"] + path,
        method=method,
        data=None if payload is None else json.dumps(payload).encode(),
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def point_branch(repository: str, base: str) -> None:
    """Start the refresh branch at base, whatever an earlier refresh left on it."""
    try:
        call("PATCH", f"/repos/{repository}/git/refs/heads/{BRANCH}", {"sha": base, "force": True})
    except urllib.error.HTTPError as error:
        # GitHub answers 422 for a branch that does not exist.
        if error.code not in (404, 422):
            raise
        call("POST", f"/repos/{repository}/git/refs", {"ref": f"refs/heads/{BRANCH}", "sha": base})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--base", required=True, help="the commit the registry was built from")
    parser.add_argument("--base-branch", required=True)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--dry-run", action="store_true", help="print the change, send nothing")
    arguments = parser.parse_args()
    repository = arguments.repository
    pull = {
        "title": TITLE,
        "head": BRANCH,
        "base": arguments.base_branch,
        "body": body(Path(TARGET), arguments.directory),
    }
    additions = [
        {
            "path": f"{TARGET}/{name}",
            "contents": base64.b64encode((arguments.directory / name).read_bytes()).decode("ascii"),
        }
        for name in FILES
    ]
    if arguments.dry_run:
        print(json.dumps({"pull": pull, "paths": [item["path"] for item in additions]}, indent=2))
        return
    owner = repository.split("/")[0]
    opened = call("GET", f"/repos/{repository}/pulls?state=open&head={owner}:{BRANCH}")
    if opened:
        print(f"{opened[0]['html_url']} is still open; merge or close it to get a newer list")
        return
    point_branch(repository, arguments.base)
    change = {
        "branch": {"repositoryNameWithOwner": repository, "branchName": BRANCH},
        "expectedHeadOid": arguments.base,
        "message": {"headline": TITLE},
        "fileChanges": {"additions": additions},
    }
    reply = call("POST", "/graphql", {"query": MUTATION, "variables": {"input": change}})
    if reply.get("errors"):
        sys.exit("; ".join(error["message"] for error in reply["errors"]))
    print(call("POST", f"/repos/{repository}/pulls", pull)["html_url"])


if __name__ == "__main__":
    main()
