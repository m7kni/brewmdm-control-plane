package schema_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestDormantReceiptMigration054FromExact053(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	const from = "0e0a1713304cdbed2678c199fea280c5bf3c934af73a7228bb855c3b5c70d789"
	prior, target, _ := savedReceiptStep(t, "054", "053", from)
	if !bytes.Contains(prior.SQL, []byte("CREATE TABLE brewfile_source_revisions")) || bytes.Contains(prior.SQL, []byte("CREATE TABLE auth_flow_attempts")) {
		t.Fatal("054 predecessor is not complete exact053")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture, _, brewfile := seedSavedReceiptCustody(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE brewfiles SET name='Retained revision' WHERE id=$1`, brewfile); err != nil {
		t.Fatal(err)
	}
	before := chainText(ctx, t, h.ApplicationPool(), savedReceiptRetained)
	history := chainText(ctx, t, h.ApplicationPool(), `SELECT jsonb_agg(to_jsonb(r) ORDER BY brewfile_id,configuration_revision)::text FROM brewfile_source_revisions r`)
	ledger := chainText(ctx, t, h.MigrationPool(), `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`)
	identity := readInstanceIdentity(ctx, t, h)
	for range 2 {
		fpApply(ctx, t, h, target)
		fpAssertCustodyAndBindings(ctx, t, h, fixture)
		if readInstanceIdentity(ctx, t, h) != identity || chainText(ctx, t, h.ApplicationPool(), savedReceiptRetained) != before || chainText(ctx, t, h.ApplicationPool(), `SELECT jsonb_agg(to_jsonb(r) ORDER BY brewfile_id,configuration_revision)::text FROM brewfile_source_revisions r`) != history {
			t.Fatal("054 changed retained identity, source history, audit, grants or movements")
		}
		if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
			t.Fatal("054 migrated catalogue differs from fresh exact054")
		}
		assertSavedReceiptLedger(ctx, t, h, prior, target, "054", ledger)
	}
	for _, pool := range []*pgxpool.Pool{h.ApplicationPool(), h.DeliveryPool(), h.AssetPool()} {
		for _, table := range []string{"auth_flow_attempts", "auth_flow_charges", "auth_flow_events"} {
			for _, query := range []string{"SELECT * FROM " + table, "DELETE FROM " + table, "TRUNCATE " + table, "INSERT INTO " + table + " SELECT * FROM " + table, "UPDATE " + table + " SET " + map[string]string{"auth_flow_attempts": "state=state", "auth_flow_charges": "charged_units=charged_units", "auth_flow_events": "reason=reason"}[table]} {
				_, err := pool.Exec(ctx, query)
				expectChainRefusal(t, err, "42501")
			}
		}
		for _, function := range []string{"auth_flow_guard_attempt", "auth_flow_reject_mutation", "auth_flow_check_graph"} {
			_, err := pool.Exec(ctx, "SELECT "+function+"()")
			expectChainRefusal(t, err, "42501")
		}
	}
	if got := chainText(ctx, t, h.MigrationPool(), `SELECT ((SELECT count(*) FROM auth_flow_attempts)+(SELECT count(*) FROM auth_flow_charges)+(SELECT count(*) FROM auth_flow_events))::text`); got != "0" {
		t.Fatal("054 manufactured admission receipts")
	}
}

// Inject failure after the real DDL, recomputing the canonical step digest. This
// exercises production atomic rollback, not a failure before any migration work.
func TestSavedReceiptMigrationsRollbackDDLAndLedger(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ id, previous, from, table string }{
		{"053", "052", "8854f407b2a3b682fa6a27bffbca97b14a4b19d580288b28630cb5132664febb", "brewfile_source_revisions"},
		{"054", "053", "0e0a1713304cdbed2678c199fea280c5bf3c934af73a7228bb855c3b5c70d789", "auth_flow_attempts"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			h := startEmptyParallel(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			prior, target, _ := savedReceiptStep(t, tc.id, tc.previous, tc.from)
			fpApply(ctx, t, h, prior)
			fixture, _, _ := seedSavedReceiptCustody(ctx, t, h)
			before := fpCatalogFingerprint(ctx, t, h)
			retained := chainText(ctx, t, h.ApplicationPool(), savedReceiptRetained)
			ledger := chainText(ctx, t, h.MigrationPool(), `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM brewmdm_schema_migrations m`)
			target.Steps = append([]appschema.Step(nil), target.Steps...)
			step := &target.Steps[len(target.Steps)-1]
			step.SQL = append(append([]byte(nil), step.SQL...), []byte("\nSELECT 1/0;\n")...)
			step.Digest = sha256.Sum256([]byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n%s", step.ID, step.FromDigest, step.ToDigest, step.SQL)))
			err := appschema.Apply(ctx, h.MigrationPool(), target)
			expectChainRefusal(t, err, "22012")
			fpAssertCustodyAndBindings(ctx, t, h, fixture)
			if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), before) || chainText(ctx, t, h.ApplicationPool(), savedReceiptRetained) != retained || chainText(ctx, t, h.MigrationPool(), `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM brewmdm_schema_migrations m`) != ledger || chainText(ctx, t, h.MigrationPool(), `SELECT digest FROM brewmdm_schema_state WHERE singleton`) != prior.HexDigest() {
				t.Fatal("failed step left DDL, grants, custody, digest or ledger changes")
			}
			var absent bool
			if err := h.MigrationPool().QueryRow(ctx, `SELECT to_regclass($1) IS NULL`, "public."+tc.table).Scan(&absent); err != nil || !absent {
				t.Fatalf("failed step retained %s: %v", tc.table, err)
			}
		})
	}
}
