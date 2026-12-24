import json
import plistlib
import tempfile
import unittest
from pathlib import Path

from generate_catalogue import (
    APPLE,
    OUTPUT,
    SOURCE,
    catalogue,
    check_local_additions,
    encoded_catalogue,
)


class AppCatalogueTest(unittest.TestCase):
    def test_vendored_catalogue_is_reproducible_and_includes_requested_apps(self):
        expected = encoded_catalogue(SOURCE, APPLE)
        self.assertEqual(OUTPUT.read_bytes(), expected.encode())
        actual = json.loads(expected)
        by_domain = {entry["domain"]: entry for entry in actual["types"]}
        for domain in (
            "com.microsoft.office",
            "com.microsoft.OneDrive",
            "com.microsoft.OneDrive-mac",
            "com.microsoft.Edge",
            "com.google.Chrome",
            "com.google.Keystone",
            "com.github.macadmins.SupportCompanion",
            "io.tailscale.ipn.macos",
        ):
            with self.subTest(domain=domain):
                self.assertEqual(by_domain[domain]["family"], "app-settings")
        for domain, title in (
            ("com.microsoft.OneDrive", "Microsoft OneDrive (Standalone)"),
            ("com.microsoft.OneDrive-mac", "Microsoft OneDrive (MAS)"),
        ):
            with self.subTest(domain=domain):
                self.assertEqual(by_domain[domain]["title"], title)
                self.assertEqual(by_domain[domain]["platforms"], ["macOS"])
                self.assertEqual(by_domain[domain]["schema"], domain)

    def test_each_onedrive_variant_keeps_reviewed_wire_types_and_bounds(self):
        bounds = {
            "DisableFirstDeleteDialog": (0, 1),
            "DisableFREAnimation": (0, 1),
            "LocalMassDeleteFileDeleteThreshold": (0, 100000),
            "MinDiskSpaceLimitInMB": (0, 10240000),
            "WarningMinDiskSpaceLimitInMB": (0, 10240000),
        }
        for suffix in ("", "-mac"):
            with self.subTest(variant=suffix):
                manifest = plistlib.loads(
                    (SOURCE / f"manifests/com.microsoft.OneDrive{suffix}.plist").read_bytes()
                )
                keys = {key["pfm_name"]: key for key in manifest["pfm_subkeys"]}
                self.assertEqual(len(keys), len(manifest["pfm_subkeys"]))
                for name, (low, high) in bounds.items():
                    with self.subTest(name=name):
                        self.assertEqual(keys[name]["pfm_type"], "integer")
                        self.assertEqual(
                            (keys[name]["pfm_range_min"], keys[name]["pfm_range_max"]),
                            (low, high),
                        )
                        self.assertNotIn("pfm_default", keys[name])

                folder = keys["DefaultFolder"]
                self.assertEqual(folder["pfm_type"], "dictionary")
                self.assertEqual(
                    [(field["pfm_name"], field["pfm_type"]) for field in folder["pfm_subkeys"]],
                    [("Path", "string"), ("TenantId", "string")],
                )
                self.assertEqual("KFMBlockOptIn" in keys, not suffix)

    def test_onedrive_updater_keeps_wire_values_separate_from_ring_labels(self):
        manifest = plistlib.loads(
            (SOURCE / "manifests/com.microsoft.OneDriveUpdater.plist").read_bytes()
        )
        tier = next(field for field in manifest["pfm_subkeys"] if field["pfm_name"] == "Tier")
        self.assertEqual(
            dict(zip(tier["pfm_range_list"], tier["pfm_range_list_titles"], strict=True)),
            {
                "Insiders": "Insiders",
                "Production": "Production (Default)",
                "Enterprise": "Enterprise (Deferred)",
            },
        )
        self.assertEqual(tier["pfm_default"], "Production")

    def test_login_manifest_excludes_the_token_forwarding_endpoint(self):
        manifest = plistlib.loads((SOURCE / "manifests/com.twocanoes.xcreds.plist").read_bytes())
        self.assertNotIn(
            "altUserEndpointURL", {key.get("pfm_name") for key in manifest["pfm_subkeys"]}
        )

    def test_a_replaced_manifest_must_reapply_local_additions(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            (source / "manifests").mkdir()
            manifest = source / "manifests/org.example.app.plist"
            (source / "local-additions.json").write_text(
                json.dumps({"org.example.app": ["LocalOption"]}), encoding="utf-8"
            )
            manifest.write_bytes(plistlib.dumps({"pfm_subkeys": [{"pfm_name": "UpstreamOption"}]}))
            with self.assertRaisesRegex(ValueError, "Re-apply the local additions.*LocalOption"):
                check_local_additions(source)
            manifest.write_bytes(
                plistlib.dumps(
                    {"pfm_subkeys": [{"pfm_name": "UpstreamOption"}, {"pfm_name": "LocalOption"}]}
                )
            )
            check_local_additions(source)

    def test_apple_always_wins_and_source_variants_keep_stable_identities(self):
        pin = "a" * 40
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            (source / "pin.json").write_text(json.dumps({"revision": pin}), encoding="utf-8")
            manifests = source / "manifests"
            manifests.mkdir()
            apple = source / "apple.json"
            apple.write_text(
                json.dumps(
                    {
                        "appleRevision": "b" * 40,
                        "types": [
                            {"schema": "alternate.settings", "payloadType": "org.example.owned"}
                        ],
                    }
                ),
                encoding="utf-8",
            )

            def manifest(name: str, domain: str, platform: str) -> Path:
                path = manifests / (name + ".plist")
                path.write_bytes(
                    plistlib.dumps(
                        {
                            "pfm_domain": domain,
                            "pfm_title": "Example",
                            "pfm_platforms": [platform],
                            "pfm_subkeys": [{"pfm_name": "Enabled", "pfm_type": "boolean"}],
                        }
                    )
                )
                return path

            for name, domain in (
                ("different-name", "ORG.EXAMPLE.OWNED"),
                ("Alternate.Settings", "org.example.extension"),
                ("different-name", "COM.APPLE.unknown"),
            ):
                with self.subTest(name=name, domain=domain):
                    collision = manifest(name, domain, "macOS")
                    with self.assertRaisesRegex(ValueError, "Apple catalogue takes precedence"):
                        catalogue(source, apple)
                    collision.unlink()

            manifest("org.example.app-macOS", "org.example.app", "macOS")
            manifest("org.example.app-iOS", "org.example.app", "iOS")
            result = catalogue(source, apple)
            self.assertEqual(result["revision"], pin)
            self.assertEqual(result["appleRevision"], "b" * 40)
            self.assertEqual(
                [(x["schema"], x["domain"], x["platforms"]) for x in result["types"]],
                [
                    ("org.example.app-iOS", "org.example.app", ["iOS"]),
                    ("org.example.app-macOS", "org.example.app", ["macOS"]),
                ],
            )
