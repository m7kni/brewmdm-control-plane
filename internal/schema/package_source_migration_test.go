package schema_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/db/migrations"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// Pin this immutable step to the complete055 snapshot, including earlier
// receipts, source revisions and cutover. A future fragment must not redefine it.
func TestPackageSourceMigration056FromExact055(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if _, err := fs.ReadFile(migrations.Files, "056_package_source_ledger.sql"); err != nil {
		t.Fatalf("immutable migration056 missing: %v", err)
	}
	const from = "e77c79b7988654b53cd2889710233f6602ee3eaa4e13edb2bd9e763ecae5bca7"
	prior, target, _ := savedReceiptStep(t, "056", "055", from)
	for _, ddl := range []string{"CREATE TABLE auth_flow_attempts", "CREATE TABLE brewfile_source_revisions", "CREATE TABLE brewfile_legacy_publication_adoptions", "CREATE TABLE mdm_cohort_target_heads"} {
		if !bytes.Contains(prior.SQL, []byte(ddl)) {
			t.Fatalf("056 predecessor missing %s", ddl)
		}
	}
	if bytes.Contains(prior.SQL, []byte("CREATE TABLE homebrew_package_source_decisions")) {
		t.Fatal("056 predecessor already has source ledger")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture, actor, brewfile := seedSavedReceiptCustody(ctx, t, h)
	app, migration := h.ApplicationPool(), h.MigrationPool()
	if _, err := app.Exec(ctx, `UPDATE brewfiles SET name='Retained current draft' WHERE id=$1`, brewfile); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO brewfile_legacy_publication_adoptions(brewfile_id,configuration_revision,name,source,source_digest,authoritative,observed_legacy_policy_revision,fleet_selector_witness,reviewed_by_user_id,reviewed_session_id,reviewed_at) VALUES($1,1,'Reviewed declaration','reviewed',sha256('reviewed'::bytea),false,1,'stored-contribution',$2,$3,clock_timestamp())`, brewfile, actor, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Exec(ctx, fmt.Sprintf(`BEGIN;
 INSERT INTO auth_flow_attempts(id,instance_id,operation,effect_contract,request_fingerprint,created_at,deadline_at,state) SELECT '%s',instance_id,'magic-confirm','admission-only',sha256('fixture'::bytea),statement_timestamp(),statement_timestamp()+interval '1 hour','claimed' FROM brewmdm_instance_identity;
 INSERT INTO auth_flow_charges SELECT id,'tenant-email-confirm',1,created_at,sha256('policy'::bytea) FROM auth_flow_attempts;
 INSERT INTO auth_flow_events SELECT '%s',id,'admitted','charged',created_at FROM auth_flow_attempts;
 COMMIT;`, uuid.New(), uuid.New())); err != nil {
		t.Fatal(err)
	}
	retained := func() string {
		return chainText(ctx, t, app, savedReceiptRetained) + chainText(ctx, t, app, `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(r) ORDER BY brewfile_id,configuration_revision) FROM brewfile_source_revisions r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY brewfile_id) FROM brewfile_legacy_publication_adoptions r))::text`) + chainText(ctx, t, migration, `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM auth_flow_attempts r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY attempt_id) FROM auth_flow_charges r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM auth_flow_events r))::text`)
	}
	before, identity := retained(), readInstanceIdentity(ctx, t, h)
	ledger := chainText(ctx, t, migration, `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`)
	broken := target
	broken.Steps = append([]appschema.Step(nil), target.Steps...)
	step := &broken.Steps[len(broken.Steps)-1]
	step.SQL = append(append([]byte(nil), step.SQL...), []byte("\nSELECT 1/0;\n")...)
	step.Digest = sha256.Sum256([]byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n%s", step.ID, step.FromDigest, step.ToDigest, step.SQL)))
	expectChainRefusal(t, appschema.Apply(ctx, migration, broken), "22012")
	if chainText(ctx, t, migration, `SELECT (to_regclass('public.homebrew_package_source_decisions') IS NULL AND to_regclass('public.homebrew_package_operation_evidence') IS NULL AND to_regclass('public.homebrew_package_inventory_witnesses') IS NULL AND to_regclass('public.homebrew_package_incarnations') IS NULL)::text`) != "true" || retained() != before || chainText(ctx, t, migration, `SELECT digest FROM brewmdm_schema_state WHERE singleton`) != from || chainText(ctx, t, migration, `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`) != ledger {
		t.Fatal("failed056 left DDL, custody or ledger changes")
	}
	for range 2 {
		fpApply(ctx, t, h, target)
		fpAssertCustodyAndBindings(ctx, t, h, fixture)
		if retained() != before || readInstanceIdentity(ctx, t, h) != identity {
			t.Fatal("056 rewrote retained history, authority grants or identity")
		}
		if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
			t.Fatal("056 migrated catalogue differs from fresh exact056")
		}
		assertSavedReceiptLedger(ctx, t, h, prior, target, "056", ledger)
	}
	for _, table := range []string{"homebrew_package_operation_evidence", "homebrew_package_inventory_witnesses", "homebrew_package_incarnations", "homebrew_package_source_decisions"} {
		if chainText(ctx, t, app, "SELECT count(*)::text FROM "+table) != "0" {
			t.Fatalf("056 manufactured historical %s", table)
		}
		for _, pool := range []*pgxpool.Pool{h.DeliveryPool(), h.AssetPool()} {
			_, err := pool.Exec(ctx, "SELECT * FROM "+table)
			expectChainRefusal(t, err, "42501")
		}
		for _, query := range []string{"DELETE FROM " + table, "TRUNCATE " + table, "UPDATE " + table + " SET device_id=device_id"} {
			_, err := app.Exec(ctx, query)
			expectChainRefusal(t, err, "42501")
		}
		if chainText(ctx, t, migration, `SELECT (has_table_privilege('brewmdm_app',$1,'SELECT') AND has_table_privilege('brewmdm_app',$1,'INSERT'))::text`, table) != "true" {
			t.Fatalf("missing application reader/producer grants on %s", table)
		}
	}
	if chainText(ctx, t, migration, `SELECT (has_column_privilege('brewmdm_app','homebrew_package_incarnations','observation_id','UPDATE') AND NOT has_table_privilege('brewmdm_app','homebrew_package_incarnations','UPDATE'))::text`) != "true" {
		t.Fatal("mutable incarnation columns do not retain bounded grants")
	}
	// Earlier guarded boundaries must survive the forward step, not just its DDL.
	for _, table := range []string{"auth_flow_attempts", "auth_flow_charges", "auth_flow_events"} {
		_, err := app.Exec(ctx, "SELECT * FROM "+table)
		expectChainRefusal(t, err, "42501")
	}
	for _, table := range []string{"brewfile_source_revisions", "brewfile_legacy_publication_adoptions"} {
		_, err := app.Exec(ctx, "DELETE FROM "+table)
		expectChainRefusal(t, err, "42501")
	}
}
