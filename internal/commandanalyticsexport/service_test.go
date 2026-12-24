package commandanalyticsexport

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestScopeCanonicalizesDeviceIDsAndUTCBounds(t *testing.T) {
	from := time.Date(2026, time.August, 14, 11, 0, 0, 0, time.FixedZone("BST", 3600))
	until := time.Date(2026, time.August, 14, 13, 0, 0, 0, time.FixedZone("BST", 3600))
	scope := Scope{
		DeviceIDs: []string{"7fa55824-4251-4bd9-99a8-e087c293e474", "1a9f62be-5ce9-4a3e-b3ca-6f819c3907ae", "7fa55824-4251-4bd9-99a8-e087c293e474"},
		From:      &from,
		Until:     &until,
	}
	if !scope.valid() {
		t.Fatal("scope should be valid")
	}
	got := scope.canonical()
	if len(got.DeviceIDs) != 2 || got.DeviceIDs[0] != "1a9f62be-5ce9-4a3e-b3ca-6f819c3907ae" || got.DeviceIDs[1] != "7fa55824-4251-4bd9-99a8-e087c293e474" {
		t.Fatalf("device IDs = %#v", got.DeviceIDs)
	}
	if got.From == nil || got.Until == nil || got.From.Location() != time.UTC || got.Until.Location() != time.UTC || !got.From.Before(*got.Until) {
		t.Fatalf("bounds = %#v", got)
	}
}

func TestMaterializeJSONAndCSVHaveStableDisclosedSchemas(t *testing.T) {
	createdAt := time.Date(2026, time.August, 14, 12, 0, 0, 0, time.UTC)
	deviceID := "1a9f62be-5ce9-4a3e-b3ca-6f819c3907ae"
	subcommand, shape, count, lastRunAt := "install", "formula", int64(2), createdAt.Add(-time.Minute)
	rows := []Row{{DeviceID: deviceID, WindowStartedAt: createdAt.Add(-time.Hour), WindowEndedAt: createdAt, Truncated: true, Subcommand: &subcommand, ArgumentShape: &shape, InvocationCount: &count, LastRunAt: &lastRunAt}}
	scope := Scope{DeviceIDs: []string{deviceID}}

	jsonArtifact, jsonDigest, err := materialize(rows, scope, JSON, 10, false, true, createdAt, createdAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	repeated, repeatedDigest, err := materialize(rows, scope, JSON, 10, false, true, createdAt, createdAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(jsonArtifact.Content, repeated.Content) || jsonDigest != repeatedDigest {
		t.Fatal("identical input did not produce stable JSON bytes and evidence digest")
	}
	var document struct {
		SchemaVersion   int   `json:"schemaVersion"`
		MaximumRows     int   `json:"maximumRows"`
		RowCount        int   `json:"rowCount"`
		Truncated       bool  `json:"truncated"`
		SourceTruncated bool  `json:"sourceTruncated"`
		Rows            []Row `json:"rows"`
	}
	if err := json.Unmarshal(jsonArtifact.Content, &document); err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != 1 || document.MaximumRows != 10 || document.RowCount != 1 || document.Truncated || !document.SourceTruncated || len(document.Rows) != 1 {
		t.Fatalf("JSON disclosure = %#v", document)
	}

	csvArtifact, _, err := materialize(rows, scope, CSV, 10, false, true, createdAt, createdAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	csvText := string(csvArtifact.Content)
	for _, required := range []string{"schemaVersion,1", "maximumRows,10", "rowCount,1", "truncated,false", "sourceTruncated,true", "deviceId,windowStartedAt,windowEndedAt,truncated,subcommand,argumentShape,invocationCount,lastRunAt"} {
		if !strings.Contains(csvText, required) {
			t.Fatalf("CSV missing %q: %s", required, csvText)
		}
	}
}
