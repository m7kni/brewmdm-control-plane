package versionlock

import (
	"os"
	"testing"
)

func TestAllZeroManifestIDIsRefused(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatalf("DecodeManifest() = %v", err)
	}
	manifest.ManifestID = "00000000-0000-0000-0000-000000000000"
	if _, _, err := CanonicalManifest(manifest); err == nil {
		t.Fatal("CanonicalManifest accepted an all-zero manifest ID")
	}
}
