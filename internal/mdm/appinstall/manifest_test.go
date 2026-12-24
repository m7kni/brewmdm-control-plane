package appinstall

import (
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestManifestRejectsOperatorURLThatCouldChangeTheFetchBoundary(t *testing.T) {
	for _, raw := range []string{
		"http://packages.example.test/agent.pkg",
		"https://user@packages.example.test/agent.pkg",
		"https://packages.example.test/agent.pkg?token=secret",
		"https://packages.example.test/agent.pkg#fragment",
	} {
		if err := (Package{URL: raw, Size: 1}).Validate(); err == nil {
			t.Errorf("Validate(%q) accepted an unsafe package URL", raw)
		}
	}
}

func TestManifestUsesManifestURLMetadataAndHexSHA256(t *testing.T) {
	packageFile := Package{URL: "https://packages.example.test/agent.pkg", Size: 32, ChunkSize: 16}
	packageFile.SHA256[0] = 1
	packageFile.Chunks = append(packageFile.Chunks, [32]byte{2}, [32]byte{3})
	manifest, err := packageFile.Manifest("app.brewmdm.daemon", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := plist.Unmarshal(manifest, &root); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	items, ok := root["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("items = %#v", root["items"])
	}
	item, ok := items[0].(map[string]any)
	if !ok {
		t.Fatalf("item = %#v", items[0])
	}
	metadata, ok := item["metadata"].(map[string]any)
	if !ok {
		t.Fatalf("metadata = %#v", item["metadata"])
	}
	for key, want := range map[string]string{"bundle-identifier": "app.brewmdm.daemon", "bundle-version": "1.2.3", "kind": "software", "title": "app.brewmdm.daemon"} {
		if got, _ := metadata[key].(string); got != want {
			t.Errorf("metadata[%q]=%q,want %q", key, got, want)
		}
	}
	assets, ok := item["assets"].([]any)
	if !ok || len(assets) != 1 {
		t.Fatalf("assets=%#v", item["assets"])
	}
	asset, ok := assets[0].(map[string]any)
	if !ok {
		t.Fatalf("asset=%#v", assets[0])
	}
	if got, _ := asset["sha256"].(string); got != "0100000000000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("sha256=%q", got)
	}
	chunks, ok := asset["sha256s"].([]any)
	if !ok || len(chunks) != 2 {
		t.Fatalf("sha256s=%#v", asset["sha256s"])
	}
	if got, _ := chunks[0].(string); got != "0200000000000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("first chunk=%q", got)
	}
}

func TestManifestRejectsMissingRequiredMetadata(t *testing.T) {
	packageFile := Package{URL: "https://packages.example.test/agent.pkg", Size: 1}
	for _, input := range [][2]string{{"", "1"}, {"app.brewmdm.daemon", ""}} {
		if _, err := packageFile.Manifest(input[0], input[1]); err == nil {
			t.Fatalf("accepted metadata %#v", input)
		}
	}
}

func TestInstallCommandCarriesOnlyFixedManifestURL(t *testing.T) {
	body, err := installCommand("123e4567-e89b-42d3-a456-426614174000", "https://control.example.test/mdm/v1/applications/0123456789abcdef0123456789abcdef/manifest")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "InstallEnterpriseApplication") || !strings.Contains(string(body), "ManifestURL") {
		t.Fatalf("unexpected command: %s", body)
	}
}
