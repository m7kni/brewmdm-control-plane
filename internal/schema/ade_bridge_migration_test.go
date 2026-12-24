package schema_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

var ade57Tables = []string{
	"mdm_ade_assignment_completions", "mdm_ade_assignment_intents", "mdm_ade_bridge_admissions",
	"mdm_ade_bridge_assignment_receipts", "mdm_ade_bridge_authentications", "mdm_ade_bridge_events",
	"mdm_ade_bridge_observations", "mdm_ade_bridge_readbacks", "mdm_ade_bridge_renewals",
	"mdm_ade_enrolment_bridges", "mdm_ade_profile_provenance", "mdm_ade_sync_attempts", "mdm_ade_sync_receipts",
}

// Pin the complete actual056 predecessor, not the historically proposed055 or
// a fragment-number cutoff: 057 adds the reserved1021 before existing1022–1026.
func TestADEBridgeMigration057FromExact056(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	const from = "fb8adc3e65b8842d487a43a024af81f436096516f6e4642e3a0b9a4f7c1d8d7f"
	prior, target, _ := savedReceiptStep(t, "057", "056", from)
	for _, ddl := range []string{"CREATE TABLE auth_flow_attempts", "CREATE TABLE brewfile_source_revisions", "CREATE TABLE brewfile_legacy_publication_adoptions", "CREATE TABLE homebrew_package_source_decisions", "CREATE TABLE mdm_cohort_target_heads"} {
		if !bytes.Contains(prior.SQL, []byte(ddl)) {
			t.Fatalf("actual056 missing %s", ddl)
		}
	}
	if bytes.Contains(prior.SQL, []byte("CREATE TABLE mdm_ade_profile_provenance")) {
		t.Fatal("predecessor contains ADE prototype")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture, actor, brewfile := seedSavedReceiptCustody(ctx, t, h)
	app, owner := h.ApplicationPool(), h.MigrationPool()
	if _, err := app.Exec(ctx, `INSERT INTO brewfile_legacy_publication_adoptions(brewfile_id,configuration_revision,name,source,source_digest,authoritative,observed_legacy_policy_revision,fleet_selector_witness,reviewed_by_user_id,reviewed_session_id,reviewed_at) VALUES($1,1,'Retained declaration','retained',sha256('retained'::bytea),false,1,'stored-contribution',$2,$3,clock_timestamp())`, brewfile, actor, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`BEGIN;
 INSERT INTO auth_flow_attempts(id,instance_id,operation,effect_contract,request_fingerprint,created_at,deadline_at,state) SELECT '%s',instance_id,'magic-confirm','admission-only',sha256('fixture'::bytea),statement_timestamp(),statement_timestamp()+interval '1 hour','claimed' FROM brewmdm_instance_identity;
 INSERT INTO auth_flow_charges SELECT id,'tenant-email-confirm',1,created_at,sha256('policy'::bytea) FROM auth_flow_attempts;
 INSERT INTO auth_flow_events SELECT '%s',id,'admitted','charged',created_at FROM auth_flow_attempts;
 COMMIT;`, uuid.New(), uuid.New())); err != nil {
		t.Fatal(err)
	}
	// Preserve nonempty056 operation and inventory custody, including its unknown
	// decision. The fixture grants no positive installation/adoption authority.
	if _, err := app.Exec(ctx, `INSERT INTO homebrew_package_operation_evidence VALUES($1,$2,$3,'homebrew-install','formula','git',sha256('result'::bytea),sha256('containment'::bytea),'before','after',clock_timestamp())`, fixture.EndpointID, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO homebrew_package_inventory_witnesses VALUES($1,$2,'formula','','git',$3,$4,'first-witness',$5,statement_timestamp(),$6,statement_timestamp(),'["1"]','{}','{}')`, uuid.New(), fixture.EndpointID, uuid.New(), uuid.New(), uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO homebrew_package_incarnations SELECT device_id,kind,tap_key,token,incarnation_id,version_window_id,true,observation_id,collected_at,facts_observation_id,facts_collected_at,versions,facts,provenance,id FROM homebrew_package_inventory_witnesses;
 INSERT INTO homebrew_package_source_decisions SELECT gen_random_uuid(),device_id,kind,tap_key,token,observation_id,collected_at,clock_timestamp(),incarnation_id,version_window_id,id,facts_observation_id,facts_collected_at,versions,facts,provenance,'unknown','unproven' FROM homebrew_package_inventory_witnesses`); err != nil {
		t.Fatal(err)
	}
	// Read all existing public table rows through migration custody, not a selected
	// projection that could overlook mutation to newer053–056 data or ACL records.
	rows, err := owner.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename NOT IN ('brewmdm_schema_state','brewmdm_schema_migrations','mdm_cohort_source_registry') ORDER BY tablename`)
	if err != nil {
		t.Fatal(err)
	}
	var retainedTables []string
	for rows.Next() {
		var n string
		if err = rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		retainedTables = append(retainedTables, n)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	retained := func() map[string]string {
		m := map[string]string{}
		for _, n := range retainedTables {
			m[n] = chainText(ctx, t, owner, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+pgx.Identifier{"public", n}.Sanitize()+` r`)
		}
		return m
	}
	before, identity := retained(), readInstanceIdentity(ctx, t, h)
	ledger := chainText(ctx, t, owner, `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`)
	registry := chainText(ctx, t, owner, `SELECT jsonb_agg(to_jsonb(r) ORDER BY source_name)::text FROM mdm_cohort_source_registry r`)
	broken := target
	broken.Steps = append([]appschema.Step(nil), target.Steps...)
	step := &broken.Steps[len(broken.Steps)-1]
	step.SQL = append(append([]byte(nil), step.SQL...), []byte("\nSELECT 1/0;\n")...)
	step.Digest = sha256.Sum256([]byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n%s", step.ID, step.FromDigest, step.ToDigest, step.SQL)))
	expectChainRefusal(t, appschema.Apply(ctx, owner, broken), "22012")
	for _, n := range ade57Tables {
		if chainText(ctx, t, owner, `SELECT (to_regclass($1) IS NULL)::text`, "public."+n) != "true" {
			t.Fatalf("failed057 retained %s", n)
		}
	}
	if !reflect.DeepEqual(retained(), before) || chainText(ctx, t, owner, `SELECT digest FROM brewmdm_schema_state WHERE singleton`) != from || chainText(ctx, t, owner, `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`) != ledger || chainText(ctx, t, owner, `SELECT jsonb_agg(to_jsonb(r) ORDER BY source_name)::text FROM mdm_cohort_source_registry r`) != registry {
		t.Fatal("failed057 changed data, ledger or registry")
	}
	for range 2 {
		fpApply(ctx, t, h, target)
		fpAssertCustodyAndBindings(ctx, t, h, fixture)
		if !reflect.DeepEqual(retained(), before) || readInstanceIdentity(ctx, t, h) != identity {
			t.Fatal("057 changed preexisting custody")
		}
		if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
			t.Fatal("migrated057 catalogue/ACL differs from fresh057")
		}
		assertSavedReceiptLedger(ctx, t, h, prior, target, "057", ledger)
	}
	if chainText(ctx, t, owner, `SELECT jsonb_agg(to_jsonb(r) ORDER BY source_name)::text FROM mdm_cohort_source_registry r WHERE NOT (source_name=ANY($1))`, ade57Tables) != registry {
		t.Fatal("057 changed prior source classifications")
	}
	for _, n := range ade57Tables {
		if chainText(ctx, t, app, "SELECT count(*)::text FROM "+n) != "0" {
			t.Fatalf("backfilled %s", n)
		}
		for _, p := range []*pgxpool.Pool{h.DeliveryPool(), h.AssetPool()} {
			_, err := p.Exec(ctx, "SELECT * FROM "+n)
			expectChainRefusal(t, err, "42501")
		}
		for _, verb := range []string{"DELETE FROM ", "TRUNCATE "} {
			_, err := app.Exec(ctx, verb+n)
			expectChainRefusal(t, err, "42501")
		}
		if chainText(ctx, t, owner, `SELECT (has_table_privilege('brewmdm_app',$1,'SELECT') AND has_table_privilege('brewmdm_app',$1,'INSERT'))::text`, n) != "true" {
			t.Fatalf("missing producer privileges %s", n)
		}
	}
	if chainText(ctx, t, owner, `SELECT (has_column_privilege('brewmdm_app','mdm_ade_enrolment_bridges','revision','UPDATE') AND NOT has_table_privilege('brewmdm_app','mdm_ade_enrolment_bridges','UPDATE') AND NOT has_column_privilege('brewmdm_app','mdm_ade_enrolment_bridges','claimed_udid','UPDATE'))::text`) != "true" {
		t.Fatal("unbounded projection update privilege")
	}
}
