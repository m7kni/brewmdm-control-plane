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

// Immutable055 owns only fragment1025; later reserved fragments must not change
// this historical proof's target, predecessor or retained rows.
func TestBrewfileLegacyPublicationMigration055FromExact054(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if _, err := fs.ReadFile(migrations.Files, "055_brewfile_legacy_publication_adoptions.sql"); err != nil {
		t.Fatalf("immutable migration055 missing: %v", err)
	}
	const from = "e42e64cdf9073d766bcf87484c15567318b215ef5f09ea690d166c62affb31fa"
	prior, target, _ := savedReceiptStep(t, "055", "054", from)
	if !bytes.Contains(prior.SQL, []byte("CREATE TABLE auth_flow_attempts")) || !bytes.Contains(prior.SQL, []byte("CREATE TABLE brewfile_source_revisions")) || bytes.Contains(prior.SQL, []byte("CREATE TABLE brewfile_legacy_publication_adoptions")) {
		t.Fatal("055 predecessor is not complete exact054")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture, actor, brewfile := seedSavedReceiptCustody(ctx, t, h)
	app, migration := h.ApplicationPool(), h.MigrationPool()
	// Genuine old publication custody with unknown mode. No current draft can
	// supply that unknown, and adding the cutover schema must not fill it.
	seed := []string{
		`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,decode(repeat('01',65),'hex'),decode(repeat('02',32),'hex'),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',clock_timestamp() FROM brewmdm_instance_identity`,
		fmt.Sprintf(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES('%s',1,'%s',clock_timestamp(),1,'{}',sha256('{}'::bytea))`, uuid.New(), actor),
		fmt.Sprintf(`UPDATE brewfiles SET compiled_policy_revision=1,name='Saved before cutover' WHERE id='%s'`, brewfile),
		fmt.Sprintf(`INSERT INTO brewfile_policy_contributions(brewfile_id,source,authoritative,configuration_revision,policy_revision) VALUES('%s','old published source',NULL,1,1)`, brewfile),
	}
	for _, query := range seed {
		if _, err := app.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	// Retain a dormant054 receipt graph as well as the existing cohort grant.
	receipt := uuid.New()
	if _, err := migration.Exec(ctx, fmt.Sprintf(`BEGIN;
 INSERT INTO auth_flow_attempts(id,instance_id,operation,effect_contract,request_fingerprint,created_at,deadline_at,state) SELECT '%s',instance_id,'magic-confirm','admission-only',sha256('fixture'::bytea),statement_timestamp(),statement_timestamp()+interval '1 hour','claimed' FROM brewmdm_instance_identity;
 INSERT INTO auth_flow_charges SELECT id,'tenant-email-confirm',1,created_at,sha256('policy'::bytea) FROM auth_flow_attempts;
 INSERT INTO auth_flow_events SELECT '%s',id,'admitted','charged',created_at FROM auth_flow_attempts;
 COMMIT;`, receipt, uuid.New())); err != nil {
		t.Fatal(err)
	}
	retained := func() string {
		return chainText(ctx, t, app, savedReceiptRetained) + chainText(ctx, t, app, `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(r) ORDER BY brewfile_id) FROM brewfile_policy_contributions r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY brewfile_id,configuration_revision) FROM brewfile_source_revisions r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY revision) FROM policy_baselines r))::text`) + chainText(ctx, t, migration, `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM auth_flow_attempts r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY attempt_id) FROM auth_flow_charges r),(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM auth_flow_events r))::text`)
	}
	before, identity := retained(), readInstanceIdentity(ctx, t, h)
	ledger := chainText(ctx, t, migration, `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`)
	// Fail after the actual055 DDL: table, trigger, grants and ledger all roll back.
	broken := target
	broken.Steps = append([]appschema.Step(nil), target.Steps...)
	step := &broken.Steps[len(broken.Steps)-1]
	step.SQL = append(append([]byte(nil), step.SQL...), []byte("\nSELECT 1/0;\n")...)
	step.Digest = sha256.Sum256([]byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n%s", step.ID, step.FromDigest, step.ToDigest, step.SQL)))
	expectChainRefusal(t, appschema.Apply(ctx, migration, broken), "22012")
	if chainText(ctx, t, migration, `SELECT (to_regclass('public.brewfile_legacy_publication_adoptions') IS NULL)::text`) != "true" || retained() != before || chainText(ctx, t, migration, `SELECT digest FROM brewmdm_schema_state WHERE singleton`) != from || chainText(ctx, t, migration, `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`) != ledger {
		t.Fatal("failed055 left DDL, ledger or custody changes")
	}
	for range 2 {
		fpApply(ctx, t, h, target)
		fpAssertCustodyAndBindings(ctx, t, h, fixture)
		if retained() != before || readInstanceIdentity(ctx, t, h) != identity {
			t.Fatal("055 rewrote history, NULL mode, receipt, movement or grant")
		}
		if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
			t.Fatal("055 migrated catalogue differs from fresh exact055")
		}
		assertSavedReceiptLedger(ctx, t, h, prior, target, "055", ledger)
	}
	if got := chainText(ctx, t, app, `SELECT count(*)::text FROM brewfile_legacy_publication_adoptions`); got != "0" {
		t.Fatal("055 automatically adopted historical declarations")
	}
	for _, pool := range []*pgxpool.Pool{h.DeliveryPool(), h.AssetPool()} {
		_, err := pool.Exec(ctx, `SELECT * FROM brewfile_legacy_publication_adoptions`)
		expectChainRefusal(t, err, "42501")
	}
	for _, table := range []string{"auth_flow_attempts", "auth_flow_charges", "auth_flow_events"} {
		_, err := app.Exec(ctx, "SELECT * FROM "+table)
		expectChainRefusal(t, err, "42501")
	}
	for _, query := range []string{`UPDATE brewfile_legacy_publication_adoptions SET name=name`, `DELETE FROM brewfile_legacy_publication_adoptions`, `TRUNCATE brewfile_legacy_publication_adoptions`, `SELECT refuse_brewfile_legacy_adoption_mutation()`} {
		_, err := app.Exec(ctx, query)
		expectChainRefusal(t, err, "42501")
	}
	if _, err := app.Exec(ctx, `INSERT INTO brewfile_legacy_publication_adoptions(brewfile_id,configuration_revision,name,source,source_digest,authoritative,observed_legacy_policy_revision,fleet_selector_witness,reviewed_by_user_id,reviewed_session_id,reviewed_at) VALUES($1,2,'Reviewed current source','current',sha256('current'::bytea),true,1,'stored-contribution',$2,$3,clock_timestamp())`, brewfile, actor, uuid.New()); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{`UPDATE brewfile_legacy_publication_adoptions SET name='forged'`, `DELETE FROM brewfile_legacy_publication_adoptions`, `TRUNCATE brewfile_legacy_publication_adoptions`} {
		_, err := migration.Exec(ctx, query)
		expectChainRefusal(t, err, "P0001")
	}
	if retained() != before {
		t.Fatal("receipt insert or immutable refusals rewrote old publication custody")
	}
}
