"""Build the console's read-only preference-domain index from reviewed plists."""

import argparse
import json
import plistlib
import re
from pathlib import Path
from typing import TypedDict

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "tools/profilemanifests"
APPLE = ROOT / "internal/mdm/schema/builder_catalogue_generated.json"
OUTPUT = ROOT / "web/src/features/mdm-configuration/app-manifest-catalogue.generated.json"
SHA = re.compile(r"[0-9a-f]{40}")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*", re.ASCII)
FAMILY = "app-settings"
# Reviewed keys added to a vendored manifest that the pinned upstream revision lacks.
LOCAL_ADDITIONS = "local-additions.json"


class Entry(TypedDict):
    family: str
    schema: str
    domain: str
    title: str
    platforms: list[str]


class Catalogue(TypedDict):
    revision: str
    appleRevision: str
    types: list[Entry]


def revision(value: object) -> str:
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("Expected an immutable Git revision.")
    return value


def source_pin(source: Path) -> str:
    return revision(json.loads((source / "pin.json").read_text(encoding="utf-8"))["revision"])


def manifest_entry(path: Path) -> Entry:
    manifest = plistlib.loads(path.read_bytes())
    domain = manifest.get("pfm_domain")
    title = manifest.get("pfm_title")
    platforms = manifest.get("pfm_platforms")
    if not (
        isinstance(domain, str)
        and IDENTIFIER.fullmatch(domain)
        and IDENTIFIER.fullmatch(path.stem)
        and isinstance(title, str)
        and title.strip()
        and isinstance(platforms, list)
        and platforms
        and all(isinstance(platform, str) and platform.strip() for platform in platforms)
        and isinstance(manifest.get("pfm_subkeys"), list)
    ):
        raise ValueError(f"Invalid app manifest metadata: {path.name}")
    return {
        "family": FAMILY,
        "schema": path.stem,
        "domain": domain,
        "title": title.strip(),
        "platforms": sorted(set(platforms)),
    }


def check_local_additions(source: Path) -> None:
    """Fail when a vendored manifest has lost a locally added key (for example after a repin)."""
    additions = json.loads((source / LOCAL_ADDITIONS).read_text(encoding="utf-8"))
    for stem, names in additions.items():
        manifest = plistlib.loads((source / "manifests" / f"{stem}.plist").read_bytes())
        present = {key.get("pfm_name") for key in manifest.get("pfm_subkeys", [])}
        missing = [name for name in names if name not in present]
        if missing:
            raise ValueError(
                f"Re-apply the local additions to {stem}.plist: missing {', '.join(missing)}."
            )


def catalogue(source: Path, apple_path: Path) -> Catalogue:
    apple = json.loads(apple_path.read_text(encoding="utf-8"))
    apple_revision = revision(apple["appleRevision"])
    if not apple["types"]:
        raise ValueError("The pinned Apple catalogue cannot be empty.")
    apple_names = {
        row[key].casefold() for row in apple["types"] for key in ("schema", "payloadType")
    }
    if (source / LOCAL_ADDITIONS).is_file():
        check_local_additions(source)
    entries = []
    seen = set()
    for path in sorted((source / "manifests").glob("*.plist")):
        entry = manifest_entry(path)
        domain, schema = entry["domain"].casefold(), entry["schema"].casefold()
        if any(
            name in apple_names or name == "com.apple" or name.startswith("com.apple.")
            for name in (domain, schema)
        ):
            raise ValueError(f"Remove {path.name}: the pinned Apple catalogue takes precedence.")
        if schema in seen:
            raise ValueError(f"Duplicate manifest identity: {path.name}")
        seen.add(schema)
        entries.append(entry)
    if not entries:
        raise ValueError("No vendored preference manifests.")
    return {"revision": source_pin(source), "appleRevision": apple_revision, "types": entries}


def encoded_catalogue(source: Path, apple: Path) -> str:
    return json.dumps(catalogue(source, apple), ensure_ascii=False, indent=2) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify without rewriting")
    args = parser.parse_args()
    expected = encoded_catalogue(SOURCE, APPLE).encode()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != expected:
            raise SystemExit("App settings catalogue is stale. Run just gen-profilemanifests.")
    else:
        OUTPUT.write_bytes(expected)


if __name__ == "__main__":
    main()
