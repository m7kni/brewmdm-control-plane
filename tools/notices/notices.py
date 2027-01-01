"""Write the third-party notices for the Go and npm code the image ships.

go-licenses finds, classifies and copies the licence and NOTICE files of the Go
packages; pnpm lists the console's packages and their declared licences. A
licence outside ALLOWED stops generation: read its terms before adding it.

The files name no versions, so a dependency update changes them only when the
set of dependencies or a licence text changes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "web" / "third-party"

# Licences that permit shipping inside an AGPL-3.0 image when their text travels with it.
ALLOWED = (
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MIT",
    "OFL-1.1",
)

# The binaries the Dockerfile copies into the image, and the platforms it is published for.
COMMANDS = (
    "./cmd/brewmdmd",
    "./cmd/brewmdm-mdm-assets",
    "./cmd/brewmdm-mdm-deny",
    "./cmd/brewmdm-fleet",
)
ARCHITECTURES = ("amd64", "arm64")
MAIN_MODULE = "github.com/m7kni/brewmdm-control-plane"

# Development dependencies whose own code or CSS ends up in the built console.
SHIPPED_DEV_PACKAGES = ("tailwindcss", "vite")
# Licence texts read from this repository for packages that publish none of their
# own. Each one is reviewed against the package's source repository.
REVIEWED_TEXTS = {
    # grafana/rrweb v2.0.0-grafana.3, 4e3b360a562b9f0e9c012e2ec69eaaeaeb4b13bb.
    "@grafana/rrdom": "tools/notices/texts/rrweb.txt",
    "@grafana/rrweb": "tools/notices/texts/rrweb.txt",
    "@grafana/rrweb-snapshot": "tools/notices/texts/rrweb.txt",
    "@grafana/rrweb-types": "tools/notices/texts/rrweb.txt",
    "@grafana/rrweb-utils": "tools/notices/texts/rrweb.txt",
    "@m7kni/tokens": "tools/notices/texts/design-system.txt",
    "@m7kni/ui": "tools/notices/texts/design-system.txt",
}
LICENCE_NAME = re.compile(r"licen[cs]e|notice|copying", re.IGNORECASE)
# A package's own licence sits at its root; a file deeper down or a NOTICE is not one.
OWN_LICENCE = re.compile(r"[^/]*(licen[cs]e|copying)[^/]*", re.IGNORECASE)
CODE_SUFFIXES = {".cjs", ".js", ".json", ".jsx", ".map", ".mjs", ".ts", ".tsx"}


def run(command: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        command,
        cwd=cwd,
        env={**os.environ, **(env or {})},
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.exit(f"{' '.join(command[:3])} failed:\n{result.stderr}")
    return result.stdout


def text_of(path: Path) -> str:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(line.rstrip() for line in lines).strip("\n")


def section(title: str, files: list[tuple[str, str]]) -> str:
    parts = ["=" * 78, title, "=" * 78]
    for name, text in files:
        parts += ["", f"--- {name} ---", "", text]
    return "\n".join(parts) + "\n"


def go_modules() -> set[str]:
    """Return the modules of every package linked into a shipped binary."""
    modules: set[str] = set()
    template = "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}"
    for arch in ARCHITECTURES:
        listed = run(
            ["go", "list", "-mod=readonly", "-deps", "-f", template, *COMMANDS],
            env={"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"},
        )
        modules.update(listed.split())
    return modules


def go_notices(go_licenses: str) -> str:
    modules = go_modules()
    goroot = Path(run(["go", "env", "GOROOT"]).strip())
    # go-licenses needs GOROOT set to tell the standard library from modules.
    env = {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOROOT": str(goroot)}
    scope = [*COMMANDS, f"--ignore={MAIN_MODULE}"]
    run([go_licenses, "check", *scope, f"--allowed_licenses={','.join(ALLOWED)}"], env=env)
    found: dict[str, list[tuple[str, str]]] = {module: [] for module in modules}
    with tempfile.TemporaryDirectory() as scratch:
        saved = Path(scratch) / "saved"
        run([go_licenses, "save", *scope, f"--save_path={saved}"], env=env)
        for path in sorted(saved.rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(saved).as_posix()
            owners = [m for m in modules if name.startswith(f"{m}/")]
            if not owners:
                sys.exit(f"go-licenses saved {name}, which no shipped module owns")
            module = max(owners, key=len)
            found[module].append((name.removeprefix(f"{module}/"), text_of(path)))
    missing = sorted(module for module, files in found.items() if not files)
    if missing:
        sys.exit(f"no licence file for: {', '.join(missing)}")
    # Homebrew keeps the toolchain's licence one level above GOROOT.
    toolchain = next(
        (p for p in (goroot / "LICENSE", goroot.parent / "LICENSE") if p.is_file()), None
    )
    if toolchain is None:
        sys.exit("the Go toolchain's LICENSE was not found beside GOROOT")
    sections = [section("Go standard library and runtime", [("LICENSE", text_of(toolchain))])]
    sections += [section(module, found[module]) for module in sorted(found)]
    return "\n".join(["Third-party notices: Go code in the server binaries\n", *sections])


def licence_allowed(expression: str) -> bool:
    return any(choice in ALLOWED for choice in expression.strip("()").split(" OR "))


def npm_packages() -> list[tuple[str, str, Path]]:
    """Return (name, declared licence, directory) for each shipped package."""
    web = ROOT / "web"
    listed = json.loads(run(["pnpm", "licenses", "list", "--prod", "--json"], cwd=web))
    packages = [
        (package["name"], licence, Path(path))
        for licence, entries in listed.items()
        for package in entries
        for path in package["paths"]
    ]
    for name in SHIPPED_DEV_PACKAGES:
        directory = web / "node_modules" / name
        manifest = json.loads((directory / "package.json").read_text(encoding="utf-8"))
        packages.append((name, manifest["license"], directory))
    return sorted(packages)


def licence_files(directory: Path) -> list[tuple[str, str]]:
    files = []
    for current, subdirectories, names in os.walk(directory):
        subdirectories[:] = sorted(d for d in subdirectories if d != "node_modules")
        for name in sorted(names):
            path = Path(current) / name
            if LICENCE_NAME.search(name) and path.suffix not in CODE_SUFFIXES:
                # Vite appends the licences of its own tooling, which never reaches the bundle.
                text = text_of(path).split("\n# Licenses of bundled dependencies")[0].rstrip()
                files.append((path.relative_to(directory).as_posix(), text))
    return files


def npm_notices() -> str:
    sections = []
    for name, licence, directory in npm_packages():
        if not licence_allowed(licence):
            sys.exit(f"{name}: licence {licence!r} is not in the allowed list")
        files = licence_files(directory)
        if not any(OWN_LICENCE.fullmatch(path) for path, _ in files):
            reviewed = REVIEWED_TEXTS.get(name)
            if reviewed is None:
                sys.exit(f"{name}: no licence text in the package")
            files.insert(0, (reviewed, text_of(ROOT / reviewed)))
        text = section(f"{name} ({licence})", files)
        # Two installed versions of a package usually carry the same text.
        if text not in sections:
            sections.append(text)
    return "\n".join(["Third-party notices: JavaScript, CSS and fonts in the console\n", *sections])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("part", choices=("go", "npm"))
    parser.add_argument("--go-licenses", default="go-licenses")
    parser.add_argument("--check", action="store_true", help="fail if the file is out of date")
    arguments = parser.parse_args()
    text = go_notices(arguments.go_licenses) if arguments.part == "go" else npm_notices()
    target = OUTPUT / f"{arguments.part}-notices.txt"
    if not arguments.check:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return
    if not target.is_file() or target.read_text(encoding="utf-8") != text:
        sys.exit(f"{target.relative_to(ROOT)} is out of date: run 'just gen-notices' and commit it")


if __name__ == "__main__":
    main()
