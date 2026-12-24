package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// TestMigrationFingerprintsPreserveStructureAndCustody runs in the shard
// packages under internal/schema/fingerprinttest/shards, one test binary per
// shard, so the full walk stays inside the per-package test watchdog. The
// helpers below keep their historical names for the migration-specific tests
// in this package.
type fpFixture = fingerprinttest.Fixture

var (
	fpApply                    = fingerprinttest.Apply
	fpSnapshotSource           = fingerprinttest.SnapshotSource
	fpSeedCustodyAndBindings   = fingerprinttest.SeedCustodyAndBindings
	fpAssertCustodyAndBindings = fingerprinttest.AssertCustodyAndBindings
	fpCatalogFingerprint       = fingerprinttest.CatalogFingerprint
)

func TestCanonicalRenameMigrationPreservesDatabase(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	current := currentSchemaCached(t)
	index := -1
	for i, step := range current.Steps {
		if step.ID == "030" {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("canonical rename migration 030 is missing")
	}
	// This test proves the rename step, not subsequent schema changes. The
	// next step's predecessor snapshot is the exact target of migration 030,
	// including its migration prefix. When 030 is last, current is that target.
	if index+1 < len(current.Steps) {
		current = fpSnapshotSource(t, current, index+1)
	}
	if string(current.Steps[index].SQL) != "SELECT 1;\n" {
		t.Fatalf("rename migration is not a physical no-op: %q", current.Steps[index].SQL)
	}
	fpApply(ctx, t, harness, current)
	fresh := fpCatalogFingerprint(ctx, t, harness)
	harness.Reset(t)
	predecessor := fpSnapshotSource(t, current, index)
	fpApply(ctx, t, harness, predecessor)
	fixture := fpSeedCustodyAndBindings(ctx, t, harness)
	identity := readInstanceIdentity(ctx, t, harness)
	capture := func(query string) string {
		t.Helper()
		var result string
		if err := harness.MigrationPool().QueryRow(ctx, query).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	ledgerQuery := `SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY id), '[]'::jsonb)::text FROM brewmdm_schema_migrations t WHERE id < '030'`
	oidQuery := `SELECT jsonb_agg(jsonb_build_array(n.nspname, c.relname, c.oid) ORDER BY c.relname)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'`
	ledger, oids := capture(ledgerQuery), capture(oidQuery)
	for range 2 {
		fpApply(ctx, t, harness, current)
		fpAssertCustodyAndBindings(ctx, t, harness, fixture)
		if readInstanceIdentity(ctx, t, harness) != identity {
			t.Fatal("rename changed instance identity")
		}
		if capture(ledgerQuery) != ledger {
			t.Fatal("rename changed existing ledger rows or timestamps")
		}
		if capture(oidQuery) != oids {
			t.Fatal("rename recreated a relation")
		}
		if got := fpCatalogFingerprint(ctx, t, harness); !bytes.Equal(got, fresh) {
			t.Fatal("upgraded catalog differs from fresh catalog")
		}
		var count int
		var digest string
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id = '030' AND from_digest = $1 AND to_digest = $2`, predecessor.HexDigest(), current.HexDigest()).Scan(&count); err != nil || count != 1 {
			t.Fatalf("rename ledger count=%d err=%v", count, err)
		}
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil || digest != current.HexDigest() {
			t.Fatalf("final digest=%s err=%v", digest, err)
		}
	}
}

// This is intentionally a structural control. A fingerprint that does not
// notice removal of one migration's ledger DDL is not evidence that a migration
// produced the intended target shape.
func TestMigrationFingerprintDiscriminatesMissingMigrationDDL(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	current := currentSchemaCached(t)
	fpApply(ctx, t, harness, current)
	before := fpCatalogFingerprint(ctx, t, harness)
	if _, err := harness.MigrationPool().Exec(ctx, "DROP TABLE public.brewmdm_schema_migrations"); err != nil {
		t.Fatalf("remove migration DDL control: %v", err)
	}
	if after := fpCatalogFingerprint(ctx, t, harness); bytes.Equal(after, before) {
		t.Fatal("catalog fingerprint did not discriminate a missing migration table")
	}
}
