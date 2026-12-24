package versionlock

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestManifestFixtureCanonicalizesIndependentOfInputOrder(t *testing.T) {
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatalf("DecodeManifest() = %v", err)
	}
	canonical, digest, err := CanonicalManifest(manifest)
	if err != nil {
		t.Fatalf("CanonicalManifest() = %v", err)
	}
	reordered := manifest
	reordered.Platforms[0], reordered.Platforms[1] = reordered.Platforms[1], reordered.Platforms[0]
	reordered.Formulae[0], reordered.Formulae[1] = reordered.Formulae[1], reordered.Formulae[0]
	other, otherDigest, err := CanonicalManifest(reordered)
	if err != nil || digest != otherDigest || !reflect.DeepEqual(canonical, other) {
		t.Fatalf("canonical form changed: digest=%s other=%s err=%v", digest, otherDigest, err)
	}
	var document map[string]any
	if err := json.Unmarshal(canonical, &document); err != nil {
		t.Fatal(err)
	}
	if _, found := document["artifactClosure"]; found {
		t.Fatal("visibility manifest contains artifact closure")
	}
}

func TestManifestRejectsUnknownFieldsIncompleteClosureAndBottleBytes(t *testing.T) {
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []func(map[string]any){
		func(v map[string]any) { v["artifactClosure"] = "not-visible" },
		func(v map[string]any) { v["bottleBytes"] = "not-custodied" },
		func(v map[string]any) { v["formulae"].([]any)[0].(map[string]any)["bottles"] = []any{} },
	} {
		var value map[string]any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		mutation(value)
		candidate, _ := json.Marshal(value)
		if _, err := DecodeManifest(candidate); err == nil {
			t.Fatal("DecodeManifest accepted an invalid visibility document")
		}
	}
}

func TestSignedAdvisoryAssignmentCoversSemanticAndRequiresRefusal(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assignment := Assignment{SchemaID: AssignmentSchemaID, SchemaVersion: 1, Semantic: AdvisoryDesiredState, RequiredConsumerCapability: VisibilityCapabilityV1, EffectiveRevision: 8, ManifestDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SnapshotID: "snapshot-2026-08-28", IssuedAt: "2026-08-28T00:00:00Z"}
	signed, err := SignAssignment(assignment, "test-signing-key", private)
	if err != nil {
		t.Fatalf("SignAssignment() = %v", err)
	}
	if err := VerifyAssignment(signed, private.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("VerifyAssignment() = %v", err)
	}
	signed.Assignment.Semantic = "enforcing"
	if err := VerifyAssignment(signed, private.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("signature did not cover advisory semantic")
	}
	if !RefuseUnsupportedConsumer(assignment, []string{"effective-policy/v2"}) {
		t.Fatal("unsupported consumer may apply presence-only subset")
	}
	if RefuseUnsupportedConsumer(assignment, []string{VisibilityCapabilityV1}) {
		t.Fatal("supported consumer was refused")
	}
}

func TestComputeDriftIsConservative(t *testing.T) {
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ComputeDrift(manifest, InventoryObservation{Attributable: true, Complete: true, Packages: []InstalledFormula{{Identity: "homebrew/core/curl", Version: "8.8.0", Revision: 1}, {Identity: "homebrew/core/sqlite", Version: "3.46.1", Revision: 1}, {Identity: "homebrew/core/unexpected", Version: "1", Revision: 0}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Drift{{Identity: "homebrew/core/curl", Status: DriftExact}, {Identity: "homebrew/core/sqlite", Status: DriftDifferent}, {Identity: "homebrew/core/unexpected", Status: DriftUnexpected}}
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("drift=%#v want %#v", result, want)
	}
	result, err = ComputeDrift(manifest, InventoryObservation{Attributable: false, Complete: true, Packages: []InstalledFormula{{Identity: "homebrew/core/curl", Version: "8.8.0", Revision: 1}}})
	if err != nil || !reflect.DeepEqual(result, []Drift{{Identity: "homebrew/core/curl", Status: DriftUnproven}, {Identity: "homebrew/core/sqlite", Status: DriftUnproven}}) {
		t.Fatalf("unattributable drift=%#v err=%v", result, err)
	}
}

func TestDiffPromotionReportsExactChangesWithoutOrderingVersions(t *testing.T) {
	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	from, err := DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	to := from
	to.ManifestID = "123e4567-e89b-42d3-a456-426614174001"
	to.Formulae = append([]Formula(nil), from.Formulae...)
	to.Formulae[0].Version = "3.45.9"
	to.Formulae[0].Dependencies = nil
	changes, err := DiffPromotion(from, to)
	if err != nil {
		t.Fatal(err)
	}
	want := []PromotionChange{{Identity: "homebrew/core/sqlite", Kind: "dependencies"}, {Identity: "homebrew/core/sqlite", Kind: "version-or-revision"}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes=%#v want %#v", changes, want)
	}
}
