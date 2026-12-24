package externaldevicemetadata

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCorrelateFrozenOutcomes(t *testing.T) {
	providerID, snapshotID, runID := uuid.New(), uuid.New(), uuid.New()
	tests := []struct {
		name             string
		records          []ExternalDeviceRecord
		endpoints        []AgentEndpointFacts
		bindings         []OwnerBinding
		wantStatus       CorrelationStatus
		wantConfidence   CorrelationConfidence
		wantEndpointRows int
	}{
		{
			name:             "verified binding",
			records:          []ExternalDeviceRecord{testRecord(providerID, snapshotID, runID, "intune-verified", "SERIAL-1", "Mac15,6", "macOS", "15.0")},
			endpoints:        []AgentEndpointFacts{testEndpoint(uuid.MustParse("11111111-1111-4111-8111-111111111111"), "SERIAL-1", "Mac15,6", "macOS", "15.0")},
			bindings:         []OwnerBinding{{ID: uuid.New(), ProviderConfigurationID: providerID, ExternalDeviceID: "intune-verified", EndpointID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), Revision: 1, Active: true}},
			wantStatus:       CorrelationVerified,
			wantConfidence:   ConfidenceVerified,
			wantEndpointRows: 1,
		},
		{
			name:             "unique full tuple high",
			records:          []ExternalDeviceRecord{testRecord(providerID, snapshotID, runID, "intune-high", "SERIAL-2", "Mac15,6", "macOS", "15.1")},
			endpoints:        []AgentEndpointFacts{testEndpoint(uuid.MustParse("22222222-2222-4222-8222-222222222222"), "SERIAL-2", "Mac15,6", "macOS", "15.1")},
			wantStatus:       CorrelationHigh,
			wantConfidence:   ConfidenceHigh,
			wantEndpointRows: 1,
		},
		{
			name:             "patch version left out is zero",
			records:          []ExternalDeviceRecord{testRecord(providerID, snapshotID, runID, "intune-patch", "SERIAL-5", "Mac15,6", "macOS", "27.3")},
			endpoints:        []AgentEndpointFacts{testEndpoint(uuid.MustParse("66666666-6666-4666-8666-666666666666"), "SERIAL-5", "Mac15,6", "macOS", "27.3.0")},
			wantStatus:       CorrelationHigh,
			wantConfidence:   ConfidenceHigh,
			wantEndpointRows: 1,
		},
		{
			name:             "serial only is uncorrelated on both sides",
			records:          []ExternalDeviceRecord{testRecord(providerID, snapshotID, runID, "intune-serial-only", "SERIAL-3", "", "", "")},
			endpoints:        []AgentEndpointFacts{testEndpoint(uuid.MustParse("33333333-3333-4333-8333-333333333333"), "SERIAL-3", "Mac15,6", "macOS", "15.2")},
			wantStatus:       CorrelationUncorrelated,
			wantConfidence:   ConfidenceNone,
			wantEndpointRows: 2,
		},
		{
			name:    "ambiguous tuple is conflict",
			records: []ExternalDeviceRecord{testRecord(providerID, snapshotID, runID, "intune-conflict", "SERIAL-4", "Mac15,6", "macOS", "15.3")},
			endpoints: []AgentEndpointFacts{
				testEndpoint(uuid.MustParse("44444444-4444-4444-8444-444444444444"), "SERIAL-4", "Mac15,6", "macOS", "15.3"),
				testEndpoint(uuid.MustParse("55555555-5555-4555-8555-555555555555"), "SERIAL-4", "Mac15,6", "macOS", "15.3"),
			},
			wantStatus:       CorrelationConflict,
			wantConfidence:   ConfidenceNone,
			wantEndpointRows: 3,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results, err := Correlate(test.records, test.endpoints, test.bindings)
			if err != nil {
				t.Fatal(err)
			}
			var primary *CorrelationResult
			for index := range results {
				if results[index].ExternalDeviceID != "" {
					primary = &results[index]
					break
				}
			}
			if primary == nil || primary.Status != test.wantStatus || primary.Confidence != test.wantConfidence {
				t.Fatalf("results = %#v, want primary %s/%s", results, test.wantStatus, test.wantConfidence)
			}
			if len(results) != test.wantEndpointRows {
				t.Fatalf("results = %#v, want %d explicit rows", results, test.wantEndpointRows)
			}
			for _, result := range results {
				if result.Status == CorrelationHigh && result.Confidence != ConfidenceHigh {
					t.Fatalf("high result confidence = %q", result.Confidence)
				}
				if result.Status == CorrelationVerified && result.Confidence != ConfidenceVerified {
					t.Fatalf("verified result confidence = %q", result.Confidence)
				}
				if result.Confidence == "medium" || result.Confidence == "low" {
					t.Fatalf("forbidden confidence = %q", result.Confidence)
				}
			}
		})
	}
}

func TestCorrelateDoesNotMoveAnOwnerBinding(t *testing.T) {
	providerID, snapshotID, runID := uuid.New(), uuid.New(), uuid.New()
	oldEndpoint := uuid.MustParse("66666666-6666-4666-8666-666666666666")
	newEndpoint := uuid.MustParse("77777777-7777-4777-8777-777777777777")
	record := testRecord(providerID, snapshotID, runID, "intune-moved", "SERIAL-5", "Mac15,6", "macOS", "15.4")
	results, err := Correlate(
		[]ExternalDeviceRecord{record},
		[]AgentEndpointFacts{testEndpoint(oldEndpoint, "SERIAL-OLD", "Mac14,2", "macOS", "14.0"), testEndpoint(newEndpoint, "SERIAL-5", "Mac15,6", "macOS", "15.4")},
		[]OwnerBinding{{ID: uuid.New(), ProviderConfigurationID: providerID, ExternalDeviceID: record.ExternalDeviceID, EndpointID: oldEndpoint, Revision: 4, Active: true}},
	)
	if err != nil {
		t.Fatal(err)
	}
	var primary *CorrelationResult
	for index := range results {
		if results[index].ExternalDeviceID == record.ExternalDeviceID {
			primary = &results[index]
			break
		}
	}
	if len(results) != 3 || primary == nil || primary.Status != CorrelationConflict || primary.EndpointID != uuid.Nil {
		t.Fatalf("results = %#v, want one-sided external conflict", results)
	}
	oldEndpointConflict := false
	for _, result := range results {
		if result.Status == CorrelationHigh || result.Status == CorrelationVerified || result.EndpointID == newEndpoint && result.ExternalDeviceID != "" {
			t.Fatalf("moved provider record was auto-linked: %#v", results)
		}
		oldEndpointConflict = oldEndpointConflict || result.EndpointID == oldEndpoint && result.Status == CorrelationConflict && result.ExternalRecordID == uuid.Nil
	}
	if !oldEndpointConflict {
		t.Fatalf("results = %#v, want historical endpoint conflict preserved", results)
	}
}

func TestCorrelateRepresentsMovedOwnerBindingAsOneSidedConflictRows(t *testing.T) {
	providerID, snapshotID, runID := uuid.New(), uuid.New(), uuid.New()
	boundEndpoint := uuid.MustParse("88888888-8888-4888-8888-888888888888")
	record := testRecord(providerID, snapshotID, runID, "intune-moved-one-sided", "SERIAL-8", "Mac15,8", "macOS", "15.8")
	results, err := Correlate(
		[]ExternalDeviceRecord{record},
		[]AgentEndpointFacts{testEndpoint(boundEndpoint, "OLD-SERIAL", "Mac14,2", "macOS", "14.0")},
		[]OwnerBinding{{ID: uuid.New(), ProviderConfigurationID: providerID, ExternalDeviceID: record.ExternalDeviceID, EndpointID: boundEndpoint, Revision: 2, Active: true}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %#v, want external and endpoint conflict rows", results)
	}
	seenExternal, seenEndpoint := false, false
	for _, result := range results {
		if result.Status != CorrelationConflict || result.Confidence != ConfidenceNone {
			t.Fatalf("result = %#v, want conflict/none", result)
		}
		if result.ExternalRecordID != uuid.Nil && result.EndpointID != uuid.Nil {
			t.Fatalf("conflict retained both identifiers: %#v", result)
		}
		if err := result.Validate(); err != nil {
			t.Fatalf("conflict result does not satisfy public contract: %v", err)
		}
		seenExternal = seenExternal || result.ExternalRecordID == record.ID
		seenEndpoint = seenEndpoint || result.EndpointID == boundEndpoint
	}
	if !seenExternal || !seenEndpoint {
		t.Fatalf("results = %#v, want both historical sides preserved", results)
	}
}

func TestCorrelateDoesNotAutoLinkEndpointBoundToDifferentExternalDevice(t *testing.T) {
	providerID, snapshotID, runID := uuid.New(), uuid.New(), uuid.New()
	endpointID := uuid.MustParse("99999999-9999-4999-8999-999999999999")
	boundRecord := testRecord(providerID, snapshotID, runID, "bound-external", "OLD-SERIAL", "Mac14,2", "macOS", "14.0")
	candidateRecord := testRecord(providerID, snapshotID, runID, "candidate-external", "NEW-SERIAL", "Mac15,9", "macOS", "15.9")
	results, err := Correlate(
		[]ExternalDeviceRecord{boundRecord, candidateRecord},
		[]AgentEndpointFacts{testEndpoint(endpointID, "NEW-SERIAL", "Mac15,9", "macOS", "15.9")},
		[]OwnerBinding{{ID: uuid.New(), ProviderConfigurationID: providerID, ExternalDeviceID: boundRecord.ExternalDeviceID, EndpointID: endpointID, Revision: 1, Active: true}},
	)
	if err != nil {
		t.Fatal(err)
	}
	endpointRows := 0
	for _, result := range results {
		if result.Status == CorrelationHigh || result.Status == CorrelationVerified {
			t.Fatalf("incompatible binding allowed automatic pair: %#v", results)
		}
		if result.EndpointID == endpointID {
			endpointRows++
		}
	}
	if endpointRows != 1 {
		t.Fatalf("results = %#v, want one endpoint-side conflict", results)
	}
}

func TestNormalizeManagedDeviceCanonicalizesOnlyDocumentedFields(t *testing.T) {
	providerID, snapshotID, runID := uuid.New(), uuid.New(), uuid.New()
	serial := "  serial-6  "
	model := " Mac15,6 "
	osName := " macOS "
	version := " 15.5 "
	record, err := NormalizeManagedDevice(providerID, snapshotID, runID, ProviderKindMicrosoftIntuneGraph, time.Date(2026, 8, 19, 12, 0, 0, 0, time.FixedZone("BST", 3600)), GraphManagedDevice{
		ID: "external-6", SerialNumber: &serial, Model: &model, OperatingSystem: &osName, OSVersion: &version,
		EnrolledDateTime: &[]string{"2026-08-18T12:00:00Z"}[0], LastSyncDateTime: &[]string{"2026-08-19T11:00:00Z"}[0],
	}, GroupMembershipNotCollected, nil)
	if err != nil {
		t.Fatal(err)
	}
	if *record.SerialNumber != "SERIAL-6" || *record.Model != "Mac15,6" || *record.OperatingSystem != "macos" || *record.OSVersion != "15.5" || record.RetrievedAt.Location() != time.UTC {
		t.Fatalf("normalized record = %#v", record)
	}
	if record.GroupMembershipState != GroupMembershipNotCollected || record.TransitiveGroupIDs != nil {
		t.Fatalf("group state = %q ids = %#v", record.GroupMembershipState, record.TransitiveGroupIDs)
	}
}

func TestNormalizeManagedDeviceRejectsNonASCIISerial(t *testing.T) {
	serial := "sé rial"
	_, err := NormalizeManagedDevice(uuid.New(), uuid.New(), uuid.New(), ProviderKindMicrosoftIntuneGraph, time.Now(), GraphManagedDevice{ID: "external", SerialNumber: &serial}, GroupMembershipNotCollected, nil)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v, want invalid input", err)
	}
}

func TestSourceLabelledViewKeepsAgentAndExternalFactsSeparate(t *testing.T) {
	endpointID, observationID := uuid.New(), uuid.New()
	rawAgent := []byte(`{"hardware":{"modelIdentifier":"Mac15,6","serialNumber":"AGENT-SERIAL"},"operatingSystem":{"name":"macOS","version":"15.6"}}`)
	externalSerial := "EXTERNAL-SERIAL"
	record := ExternalDeviceRecord{ID: uuid.New(), ProviderConfigurationID: uuid.New(), ProviderKind: ProviderKindMicrosoftIntuneGraph, ExternalDeviceID: "external-source", SnapshotID: uuid.New(), SyncRunID: uuid.New(), RetrievedAt: time.Now().UTC(), SerialNumber: &externalSerial, GroupMembershipState: GroupMembershipNotCollected}
	view := DeviceMetadataView{EndpointID: endpointID, Agent: &AgentObservedFacts{Source: SourceAgentObserved, ObservationID: observationID, CollectedAt: time.Now().UTC(), AcceptedAt: time.Now().UTC(), Facts: rawAgent}, External: &ExternalFacts{Source: SourceMicrosoftIntuneGraph, ObservedAt: record.RetrievedAt, Record: record}}
	if view.Agent.Source != SourceAgentObserved || view.External.Source != SourceMicrosoftIntuneGraph || !bytes.Equal(view.Agent.Facts, rawAgent) || *view.External.Record.SerialNumber != externalSerial {
		t.Fatalf("source-labelled view = %#v", view)
	}
	if bytes.Contains(view.Agent.Facts, []byte(externalSerial)) || bytes.Contains([]byte(*view.External.Record.SerialNumber), []byte("AGENT-SERIAL")) {
		t.Fatal("one source overwrote the other")
	}
}

func testRecord(providerID, snapshotID, runID uuid.UUID, externalID, serial, model, operatingSystem, version string) ExternalDeviceRecord {
	var serialPointer, modelPointer, operatingSystemPointer, versionPointer *string
	if serial != "" {
		serialPointer = &serial
	}
	if model != "" {
		modelPointer = &model
	}
	if operatingSystem != "" {
		operatingSystemPointer = &operatingSystem
	}
	if version != "" {
		versionPointer = &version
	}
	return ExternalDeviceRecord{ID: uuid.New(), ProviderConfigurationID: providerID, ProviderKind: ProviderKindMicrosoftIntuneGraph, ExternalDeviceID: externalID, SnapshotID: snapshotID, SyncRunID: runID, RetrievedAt: time.Now().UTC(), SerialNumber: serialPointer, Model: modelPointer, OperatingSystem: operatingSystemPointer, OSVersion: versionPointer, GroupMembershipState: GroupMembershipNotCollected}
}

func testEndpoint(endpointID uuid.UUID, serial, model, operatingSystem, version string) AgentEndpointFacts {
	normalized, err := NormalizeAgentEndpointFacts(endpointID, &serial, &model, &operatingSystem, &version)
	if err != nil {
		panic(err)
	}
	return normalized
}
