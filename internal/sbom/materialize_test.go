package sbom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/sbom/validation"
)

func TestMaterializeCycloneDXAndSPDXPreserveEvidenceWithoutFabricatingLicence(t *testing.T) {
	now := time.Date(2026, 8, 12, 22, 1, 2, 300, time.UTC)
	licence := "MIT OR Apache-2.0"
	earliest, latest := now.Add(-time.Hour), now.Add(-time.Hour)
	input := MaterializeInput{
		InstanceID: "11111111-1111-4111-8111-111111111111", ArtifactID: "22222222-2222-4222-8222-222222222222",
		Scope: FleetScope(), SourceAt: now, GeneratedAt: now.Add(time.Second), MaximumComponents: MaximumComponents,
		Selections: []InventorySelection{{DeviceID: "33333333-3333-4333-8333-333333333333", InventoryHeadObservationID: "44444444-4444-4444-8444-444444444444", InventoryContentObservationID: "55555555-5555-4555-8555-555555555555", SourceCollectionTime: now.Add(-time.Hour), ContentCollectionTime: now.Add(-2 * time.Hour), EvidenceDigest: string(bytes.Repeat([]byte{'a'}, 64)), EvidenceContentHash: "endpoint-hash", EvidenceContentHashAlgorithm: "brewmdm-content-hash"}},
		Components: []Component{
			{DeviceID: "33333333-3333-4333-8333-333333333333", InventoryHeadObservationID: "44444444-4444-4444-8444-444444444444", InventoryContentObservationID: "55555555-5555-4555-8555-555555555555", SourceCollectionTime: now.Add(-time.Hour), ContentCollectionTime: now.Add(-2 * time.Hour), EvidenceDigest: string(bytes.Repeat([]byte{'a'}, 64)), EvidenceContentHash: "endpoint-hash", EvidenceContentHashAlgorithm: "brewmdm-content-hash", Kind: "formula", Tap: "homebrew/core", Token: "hello", InstalledVersion: "1.2.3", Licence: &licence},
			{DeviceID: "33333333-3333-4333-8333-333333333333", InventoryHeadObservationID: "44444444-4444-4444-8444-444444444444", InventoryContentObservationID: "55555555-5555-4555-8555-555555555555", SourceCollectionTime: now.Add(-time.Hour), ContentCollectionTime: now.Add(-2 * time.Hour), EvidenceDigest: string(bytes.Repeat([]byte{'a'}, 64)), EvidenceContentHash: "endpoint-hash", EvidenceContentHashAlgorithm: "brewmdm-content-hash", Kind: "cask", Tap: "homebrew/cask", Token: "example", InstalledVersion: "4"},
		},
		Summary: ProvenanceSummary{DevicesInScope: 1, DevicesRepresented: 1, LicencesNoAssertion: 1, SourceCollectionTimeEarliest: &earliest, SourceCollectionTimeLatest: &latest},
	}
	for _, format := range []Format{CycloneDX17JSON, SPDX301JSONLD} {
		input.Format = format
		first, err := Materialize(input)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		second, err := Materialize(input)
		if err != nil {
			t.Fatalf("%s repeat: %v", format, err)
		}
		if !bytes.Equal(first.Content, second.Content) {
			t.Fatalf("%s is not deterministic", format)
		}
		var decoded map[string]any
		if json.Unmarshal(first.Content, &decoded) != nil {
			t.Fatalf("%s invalid JSON", format)
		}
		if format == CycloneDX17JSON && bytes.Contains(first.Content, []byte(`"signature"`)) {
			t.Fatal("CycloneDX gained conflicting signature")
		}
		if !bytes.Contains(first.Content, []byte("inventoryContentObservationId")) {
			t.Fatalf("%s lost provenance", format)
		}
		if format == CycloneDX17JSON {
			if err := validation.ValidateCycloneDX(first.Content); err != nil {
				t.Fatalf("CycloneDX schema: %v", err)
			}
		} else if err := validation.ValidateSPDXStructure(first.Content); err != nil {
			t.Fatalf("SPDX schema: %v", err)
		}
	}
}

func TestMaterializeAcceptsExactMaximumWithoutTruncation(t *testing.T) {
	now := time.Date(2026, 8, 12, 22, 1, 2, 0, time.UTC)
	selection := fixtureSelection(now)
	component := fixtureComponent(selection)
	earliest, latest := selection.SourceCollectionTime, selection.SourceCollectionTime
	_, err := Materialize(MaterializeInput{
		InstanceID:        "11111111-1111-4111-8111-111111111111",
		ArtifactID:        "22222222-2222-4222-8222-222222222222",
		Format:            CycloneDX17JSON,
		Scope:             FleetScope(),
		SourceAt:          now,
		GeneratedAt:       now,
		MaximumComponents: 1,
		Selections:        []InventorySelection{selection},
		Components:        []Component{component},
		Summary: ProvenanceSummary{DevicesInScope: 1, DevicesRepresented: 1, LicencesNoAssertion: 1,
			SourceCollectionTimeEarliest: &earliest, SourceCollectionTimeLatest: &latest},
	})
	if err != nil {
		t.Fatalf("exact full non-truncated export: %v", err)
	}
}

func TestSPDXPreservesAffirmativeNoLicence(t *testing.T) {
	now := time.Date(2026, 8, 12, 22, 1, 2, 0, time.UTC)
	none := "NONE"
	selection := fixtureSelection(now)
	component := fixtureComponent(selection)
	component.Licence = &none
	earliest, latest := selection.SourceCollectionTime, selection.SourceCollectionTime
	document, err := Materialize(MaterializeInput{
		InstanceID: "11111111-1111-4111-8111-111111111111", ArtifactID: "22222222-2222-4222-8222-222222222222",
		Format: SPDX301JSONLD, Scope: FleetScope(), SourceAt: now, GeneratedAt: now,
		MaximumComponents: MaximumComponents,
		Selections:        []InventorySelection{selection},
		Components:        []Component{component},
		Summary: ProvenanceSummary{DevicesInScope: 1, DevicesRepresented: 1,
			SourceCollectionTimeEarliest: &earliest, SourceCollectionTimeLatest: &latest},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(document.Content, []byte("ExpandedLicensing/NoneLicense")) || bytes.Contains(document.Content, []byte("ExpandedLicensing/NoAssertionLicense")) {
		t.Fatalf("affirmative none was not preserved: %s", document.Content)
	}
	if err := validation.ValidateSPDXStructure(document.Content); err != nil {
		t.Fatal(err)
	}
}

func TestMaterializeRejectsComponentOutsideSelectedEvidence(t *testing.T) {
	now := time.Date(2026, 8, 12, 22, 1, 2, 0, time.UTC)
	selection := fixtureSelection(now)
	component := fixtureComponent(selection)
	component.EvidenceDigest = string(bytes.Repeat([]byte{'b'}, 64))
	earliest, latest := selection.SourceCollectionTime, selection.SourceCollectionTime
	_, err := Materialize(MaterializeInput{
		InstanceID: "11111111-1111-4111-8111-111111111111", ArtifactID: "22222222-2222-4222-8222-222222222222",
		Format: CycloneDX17JSON, Scope: FleetScope(), SourceAt: now, GeneratedAt: now,
		MaximumComponents: MaximumComponents, Selections: []InventorySelection{selection}, Components: []Component{component},
		Summary: ProvenanceSummary{DevicesInScope: 1, DevicesRepresented: 1, SourceCollectionTimeEarliest: &earliest, SourceCollectionTimeLatest: &latest},
	})
	if err == nil {
		t.Fatal("accepted component outside selected evidence")
	}
}

func fixtureSelection(now time.Time) InventorySelection {
	return InventorySelection{
		DeviceID: "33333333-3333-4333-8333-333333333333", InventoryHeadObservationID: "44444444-4444-4444-8444-444444444444",
		InventoryContentObservationID: "55555555-5555-4555-8555-555555555555", SourceCollectionTime: now.Add(-time.Hour),
		ContentCollectionTime: now.Add(-2 * time.Hour), EvidenceDigest: string(bytes.Repeat([]byte{'a'}, 64)),
		EvidenceContentHash: "endpoint-hash", EvidenceContentHashAlgorithm: "brewmdm-content-hash",
	}
}

func fixtureComponent(selection InventorySelection) Component {
	return Component{
		DeviceID: selection.DeviceID, InventoryHeadObservationID: selection.InventoryHeadObservationID,
		InventoryContentObservationID: selection.InventoryContentObservationID, SourceCollectionTime: selection.SourceCollectionTime,
		ContentCollectionTime: selection.ContentCollectionTime, EvidenceDigest: selection.EvidenceDigest,
		EvidenceContentHash: selection.EvidenceContentHash, EvidenceContentHashAlgorithm: selection.EvidenceContentHashAlgorithm,
		Kind: "formula", Tap: "homebrew/core", Token: "hello", InstalledVersion: "1.2.3",
	}
}
