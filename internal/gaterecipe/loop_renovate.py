"""Hold existing Renovate heads and release only this run's hold."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

HOLD = "loop-renovate-hold"
BOT = "rknightion-renovate[bot]"
REPO = "repos/{owner}/{repo}"


def gh(*args: str) -> str:
    return subprocess.check_output(["gh", *args], text=True, timeout=60).strip()


def pages(endpoint: str) -> list[dict]:
    data = gh("api", f"{REPO}/{endpoint}", "--paginate", "--slurp")
    return [item for page in json.loads(data) for item in page]


def open_pulls() -> dict[str, dict]:
    return {
        str(pr["number"]): pr
        for pr in pages("pulls?state=open&base=main&per_page=100")
        if pr["user"]["login"] == BOT
        and pr["head"]["repo"]
        and pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"]
    }


def hold(run: Path, receipt: Path) -> None:
    # A new label is an exclusive claim. The required check sees it even on
    # a head that arrived after this census. A green head needs a draft too,
    # since the next bot dispatch can re-enable a disabled merge.
    if receipt.exists():
        sys.exit(f"{receipt} already exists. Check the previous hold before starting another.")
    gh("label", "create", HOLD, "--description", run.name)
    with receipt.open("x", encoding="utf-8") as stream:
        pulls = {n: pr for n, pr in open_pulls().items() if not pr["draft"]}
        for number, pr in pulls.items():
            print(number, pr["head"]["sha"], int(bool(pr["auto_merge"])), file=stream, flush=True)
            gh("pr", "ready", number, "--undo")
    print(f"Held Renovate for {run.name}. Saved {len(pulls)} heads in {receipt}")


def retry_held_check(sha: str) -> None:
    data = gh("api", f"{REPO}/commits/{sha}/check-runs?check_name=ci-success&filter=latest")
    for check in json.loads(data)["check_runs"]:
        if check["conclusion"] != "failure":
            continue
        job_id = str(check["id"])
        job = json.loads(gh("api", f"{REPO}/actions/jobs/{job_id}"))
        failures = [step["name"] for step in job["steps"] if step["conclusion"] == "failure"]
        if job["head_sha"] == sha and failures == ["Check Renovate queue ownership"]:
            gh("run", "rerun", "--job", job_id)
            print(f"Rechecking held sentinel {job_id}")


def release(run: Path, receipt: Path) -> None:
    saved = {
        n: (sha, armed)
        for n, sha, armed in (line.split() for line in receipt.read_text().splitlines())
    }
    owner = next((label for label in pages("labels?per_page=100") if label["name"] == HOLD), None)
    if owner is not None:
        if owner["description"] != run.name:
            sys.exit(f"Another run owns {HOLD}")
        gh("label", "delete", HOLD, "--yes")
    # Repeating release after a transport failure only touches open bot PRs
    # and replays the sentinel, never a failed test or build.
    for number, pr in open_pulls().items():
        sha = pr["head"]["sha"]
        if number in saved:
            if pr["draft"]:
                gh("pr", "ready", number)
            if saved[number] == (sha, "1") and not pr["auto_merge"]:
                gh("pr", "merge", number, "--auto", "--squash", "--match-head-commit", sha)
        retry_held_check(sha)
    receipt.rename(run / "renovate-released")
    print(f"Released Renovate for {run.name}")


if __name__ == "__main__":
    action, directory = sys.argv[1:]
    folder = Path(directory).resolve(strict=True)
    if folder.parent != Path("codex").resolve() or not re.fullmatch(r"run-\d{8}-\d+", folder.name):
        sys.exit("Expected codex/run-YYYYMMDD-N")
    if action not in ("hold", "release"):
        sys.exit("Expected hold or release")
    (hold if action == "hold" else release)(folder, folder / "renovate-held")
