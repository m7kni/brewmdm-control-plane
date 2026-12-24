package httpapi

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
)

func TestADEMigrationDeadlineOpenAPI(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addADEReadOpenAPI(document)
	_, schemas := openAPIComponents(document)
	device := schemas["ADEDeviceRead"].(map[string]any)
	properties := device["properties"].(map[string]any)
	deadline, ok := properties["migrationDeadline"].(map[string]any)
	if !ok {
		t.Fatal("migrationDeadline schema missing")
	}
	choices, ok := deadline["oneOf"].([]any)
	if !ok || len(choices) != 2 {
		t.Fatal("migrationDeadline must be nullable")
	}
	date, ok := choices[0].(map[string]any)
	if !ok || date["type"] != "string" || date["format"] != "date-time" {
		t.Fatal("migrationDeadline must be a date-time string")
	}
	null, ok := choices[1].(map[string]any)
	if !ok || null["type"] != "null" {
		t.Fatal("migrationDeadline must allow null")
	}
}

func TestADEDeviceReadReturnsMigrationDeadline(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	raw, err := os.ReadFile("testdata/ade-read/deadline-sync.synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	// SYNTHETIC upstream input shaped like the recorded sync response. It is pushed
	// through the real decoder, store and mounted API; it is not a recorded Apple response.
	f.syncBody = string(raw)
	f.register("DEADLINE", "ABSENT")
	for _, path := range []string{"/api/v1/mdm/ade-devices", "/api/v1/mdm/ade-devices/" + aderead.RecordID("DEADLINE"), "/api/v1/mdm/ade-devices/" + aderead.RecordID("ABSENT")} {
		w := f.get(path)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		var records []map[string]json.RawMessage
		if path == "/api/v1/mdm/ade-devices" {
			if err := json.Unmarshal(body["devices"], &records); err != nil {
				t.Fatal(err)
			}
		} else {
			var record map[string]json.RawMessage
			if err := json.Unmarshal(body["device"], &record); err != nil {
				t.Fatal(err)
			}
			records = append(records, record)
		}
		wantCount := 1
		if path == "/api/v1/mdm/ade-devices" {
			wantCount = 2
		}
		if len(records) != wantCount {
			t.Fatalf("%s returned %d devices, want %d", path, len(records), wantCount)
		}
		for _, record := range records {
			var serial string
			if err := json.Unmarshal(record["serial"], &serial); err != nil {
				t.Fatal(err)
			}
			if serial != "DEADLINE" && serial != "ABSENT" {
				t.Fatalf("unexpected serial %q", serial)
			}
			want := `null`
			if serial == "DEADLINE" {
				want = `"2027-01-02T03:04:05Z"`
			}
			if string(record["migrationDeadline"]) != want {
				t.Errorf("%s %s migrationDeadline=%s want %s", path, serial, record["migrationDeadline"], want)
			}
		}
	}
}
