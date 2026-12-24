package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A build may carry an empty placeholder registry, which is not a fault; data that
// has expired still warns.
func TestEmbeddedAvailabilityWarnsOnlyForShippedData(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	service, err := catalogue.NewAvailabilityService(testdb.StartWithSchema(t, source).ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.AvailabilityIndexLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	expired := time.Now().UTC().Add(-365 * 24 * time.Hour).Truncate(time.Second)
	payload, err := availabilityindex.Encode(availabilityindex.Source{BuiltAt: expired, SourceAsOf: expired, GeneratorVersion: "test-1",
		Entries: []availabilityindex.Entry{{Kind: availabilityindex.KindFormula, Identity: "jq", KnownMask: 1, BottleMask: 1}}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	placeholder, err := availabilityindex.Encode(availabilityindex.Source{BuiltAt: time.Unix(0, 0).UTC(), SourceAsOf: time.Unix(0, 0).UTC(), GeneratorVersion: "test-1"}, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, level, message string
		load                 func() (*availabilityindex.Registry, error)
	}{
		{"an empty placeholder", "INFO", "no availability data shipped", func() (*availabilityindex.Registry, error) { return availabilityindex.Parse(placeholder, limits) }},
		{"expired data", "WARN", "embedded availability registry was not activated", func() (*availabilityindex.Registry, error) { return availabilityindex.Parse(payload, limits) }},
	} {
		var output bytes.Buffer
		if err := publishEmbeddedAvailability(context.Background(), service, tc.load, slog.New(slog.NewJSONHandler(&output, nil))); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var record struct {
			Level   string `json:"level"`
			Message string `json:"msg"`
		}
		if err := json.Unmarshal(output.Bytes(), &record); err != nil || record.Level != tc.level || record.Message != tc.message {
			t.Errorf("%s logged %q (%v), want %s %q", tc.name, output.String(), err, tc.level, tc.message)
		}
	}
}
