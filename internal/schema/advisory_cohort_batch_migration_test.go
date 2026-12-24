package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestAdvisoryCohortBatchMigration314(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	i := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "314" })
	if i < 1 || current.Steps[i-1].ID != "313" {
		t.Fatal("missing 313 to 314 transition")
	}
	target := current
	if i+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, i+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, i))
	fixture := seedEpisodeMaterial(t, h)
	app := h.ApplicationPool()
	seed := func() {
		id := uuid.New()
		mustExec(ctx, t, app, episodeRefreshSQL, id)
		mustExec(ctx, t, app, episodeAssessmentSQL, id, fixture.device, fixture.observation, "zero-findings")
	}
	seed()
	mustExec(ctx, t, app, `INSERT INTO posture_verdict_states(enrolment_id,policy_id,state,changed_at)
 VALUES($1,'example','unknown',now())`, fixture.enrol)
	const rules = `INSERT INTO posture_rule_result_states(enrolment_id,rule_id,state,changed_at)
 VALUES($1,'example-a','unknown','2026-01-01 UTC'),($1,'example-b','compliant','2026-01-01 UTC')`
	mustExec(ctx, t, app, rules, fixture.enrol)
	const prior = `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM mdm_cohort_source_movements m
 WHERE source_name IN ('advisory_package_assessments','advisory_findings','posture_rule_result_states')`
	before := chainText(ctx, t, h.MigrationPool(), prior)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, i+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	if chainText(ctx, t, h.MigrationPool(), prior) != before {
		t.Fatal("migration changed recorded movements")
	}
	seed()
	if chainText(ctx, t, h.MigrationPool(), prior) == before {
		t.Fatal("upgraded trigger missed an assessment")
	}
	// Replay exactly the same rule rows. Both sides of the new DELETE
	// and INSERT pair must match the old trigger's original evidence.
	mustExec(ctx, t, app, `DELETE FROM posture_rule_result_states WHERE enrolment_id=$1`, fixture.enrol)
	mustExec(ctx, t, app, rules, fixture.enrol)
	var matched int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM (
 SELECT coalesce(new_key,old_key), coalesce(new_row,old_row)
 FROM mdm_cohort_source_movements WHERE source_name='posture_rule_result_states'
 GROUP BY 1,2 HAVING count(*)=3 AND count(*) FILTER (WHERE operation='INSERT' AND old_key IS NULL AND old_row IS NULL)=2
 AND count(*) FILTER (WHERE operation='DELETE' AND new_key IS NULL AND new_row IS NULL)=1
 ) matching`).Scan(&matched); err != nil || matched != 2 {
		t.Fatalf("rule movement pairs matching prior evidence = %d, want 2: %v", matched, err)
	}
	var restricted bool
	if err := app.QueryRow(ctx, `SELECT p.prosecdef AND pg_get_userbyid(p.proowner)='brewmdm_migration'
 AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND has_function_privilege('brewmdm_receipt_maintenance',p.oid,'EXECUTE')
 AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.privilege_type='EXECUTE'
   AND a.grantee NOT IN (p.proowner,'brewmdm_receipt_maintenance'::regrole))
 FROM pg_proc p WHERE p.oid='public.record_cohort_movement_batch()'::regprocedure`).Scan(&restricted); err != nil || !restricted {
		t.Fatalf("movement trigger privileges: %v, %v", restricted, err)
	}
}
