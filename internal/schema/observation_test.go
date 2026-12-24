package schema_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestSchemaReportTracksOnlyValidatedCommittedDigests(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	bounds := appschema.Bounds{Lock: time.Second, Statement: 5 * time.Second, Apply: 20 * time.Second}
	old := sourceFromSQL(syntheticBaseSQL())
	current := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE report_one(id integer); CREATE TABLE report_two(id integer);"), old.Digest, []string{syntheticLedgerSQL() + "CREATE TABLE report_one(id integer);", "CREATE TABLE report_two(id integer);"})
	check := func(report appschema.ApplyReport, before, after string, steps int) {
		t.Helper()
		var output bytes.Buffer
		report.Record(obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&output, nil))))
		var fields map[string]any
		if err := json.Unmarshal(output.Bytes(), &fields); err != nil {
			t.Fatal(err)
		}
		if fields["schema.before"] != before || fields["schema.after"] != after || fields["schema.steps"] != float64(steps) {
			t.Fatalf("schema report did not match committed fixture state: %s", output.String())
		}
		if duration, ok := fields["schema.duration_seconds"].(float64); !ok || duration <= 0 {
			t.Fatal("missing measured schema duration")
		}
	}
	report, err := appschema.ApplyWithReport(ctx, harness.MigrationPool(), old, bounds)
	if err != nil {
		t.Fatal(err)
	}
	check(report, "empty", old.HexDigest(), 0)
	report, err = appschema.ApplyWithReport(ctx, harness.MigrationPool(), current, bounds)
	if err != nil {
		t.Fatal(err)
	}
	check(report, old.HexDigest(), current.HexDigest(), 2)
	report, err = appschema.ApplyWithReport(ctx, harness.MigrationPool(), current, bounds)
	if err != nil {
		t.Fatal(err)
	}
	check(report, current.HexDigest(), current.HexDigest(), 0)
	const seed = "synthetic-private-forged-schema-digest-f7b3"
	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE brewmdm_schema_state SET digest=$1", seed); err != nil {
		t.Fatal(err)
	}
	report, err = appschema.ApplyWithReport(ctx, harness.MigrationPool(), current, bounds)
	if !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("forged state accepted: %v", err)
	}
	check(report, "unknown", "unknown", 0)
	var output bytes.Buffer
	report.Record(obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&output, nil))))
	obstest.AssertNoLeaks(t, output.Bytes(), []byte(seed))

	// A committed unmarked segment followed by a refused bounded step must
	// report its real checkpoint, not the requested final digest or attempted DDL.
	harness.Reset(t)
	if err := appschema.Apply(ctx, harness.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	interrupted := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE report_checkpoint(id integer);"), old.Digest, []string{syntheticLedgerSQL() + "CREATE TABLE report_checkpoint(id integer);", "-- brewmdm-transaction-budget: bounded\nSELECT 1/0;"})
	report, err = appschema.ApplyWithReport(ctx, harness.MigrationPool(), interrupted, bounds)
	if err == nil {
		t.Fatal("failed marked step accepted")
	}
	var stored string
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT digest FROM brewmdm_schema_state WHERE singleton").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != interrupted.Steps[0].ToDigest {
		t.Fatal("fixture did not retain the committed checkpoint")
	}
	check(report, old.HexDigest(), stored, 1)
}
