package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// 069 ends an ADE eligibility epoch in the database: a checked-out enrolment
// cannot carry ade (CHECK and a BEFORE trigger), and a bridge leaving active
// clears the enrolment it activated. Both clears are pinned definers with no
// application grant; the application role still holds no ade write.
func TestADEEligibilityEpochMigration069ExtendsExact068(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "069" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "068" {
		t.Fatal("069 requires immutable 068 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("069 predecessor is not the exact 068 schema")
	}
	marker := []byte("CREATE FUNCTION clear_mdm_ade_eligibility_on_bridge_end()")
	if bytes.Contains(prior.SQL, marker) || !bytes.Contains(target.SQL, marker) {
		t.Fatal("069 is not the ADE eligibility epoch-end step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 069 catalog differs from a fresh install")
	}
	var insert, update, execute bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT'),has_column_privilege('brewmdm_app','mdm_enrolments','ade','UPDATE'),
 has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_checkout()','EXECUTE')
 OR has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_bridge_end()','EXECUTE')`).Scan(&insert, &update, &execute); err != nil {
		t.Fatal(err)
	}
	if insert || update || execute {
		t.Fatalf("069 application privileges insert=%v update=%v execute=%v", insert, update, execute)
	}
	var functions int
	var definer, pinned bool
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*),bool_and(prosecdef),bool_and(proconfig=ARRAY['search_path=pg_catalog']) FROM pg_proc WHERE proname IN ('clear_mdm_ade_eligibility_on_checkout','clear_mdm_ade_eligibility_on_bridge_end')`).Scan(&functions, &definer, &pinned); err != nil || functions != 2 || !definer || !pinned {
		t.Fatal("069 epoch-end functions are not two pinned definers", functions, err)
	}
	var triggers int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE (tgname='mdm_ade_eligibility_checkout' AND tgrelid='mdm_enrolments'::regclass AND tgfoid='clear_mdm_ade_eligibility_on_checkout()'::regprocedure)
 OR (tgname='mdm_ade_eligibility_bridge_end' AND tgrelid='mdm_ade_enrolment_bridges'::regclass AND tgfoid='clear_mdm_ade_eligibility_on_bridge_end()'::regprocedure)`).Scan(&triggers); err != nil || triggers != 2 {
		t.Fatal("069 epoch-end triggers are not installed", triggers, err)
	}
	var check string
	if err = h.MigrationPool().QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='mdm_enrolments_ade_epoch_check' AND conrelid='mdm_enrolments'::regclass AND convalidated`).Scan(&check); err != nil {
		t.Fatal("069 epoch CHECK is absent", err)
	}
}
