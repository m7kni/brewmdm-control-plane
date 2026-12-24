package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// 065 starts at the exact 064 schema. It adds definer triggers that clear
// mdm_enrolments.ade when an active ADE bridge loses its assignment or its
// credential version, and grants the application role nothing new.
func TestADEEligibilityLossMigration065ExtendsExact064(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "065" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "064" {
		t.Fatal("065 requires immutable 064 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("065 predecessor is not the exact 064 schema")
	}
	if !bytes.Contains(prior.SQL, []byte("CREATE FUNCTION project_mdm_ade_enrolment_activation()")) || bytes.Contains(prior.SQL, []byte("clear_mdm_ade_eligibility_for_serial")) ||
		!bytes.Contains(target.SQL, []byte("CREATE FUNCTION clear_mdm_ade_eligibility_for_serial(")) {
		t.Fatal("065 is not the ADE eligibility loss step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	var insertBefore, updateBefore bool
	if err = app.QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT'),has_column_privilege('brewmdm_app','mdm_enrolments','ade','UPDATE')`).Scan(&insertBefore, &updateBefore); err != nil || insertBefore || updateBefore {
		t.Fatal("064 premise changed: the application role was expected to hold no ade write", err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 065 catalog differs from a fresh install")
	}
	var insert, update, execute bool
	if err = app.QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT'),has_column_privilege('brewmdm_app','mdm_enrolments','ade','UPDATE'),
 has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_for_serial(text,text,boolean,text,boolean)','EXECUTE')
 OR has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_assignment_change()','EXECUTE')
 OR has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_credential_change()','EXECUTE')`).Scan(&insert, &update, &execute); err != nil {
		t.Fatal(err)
	}
	if insert || update || execute {
		t.Fatalf("065 application privileges insert=%v update=%v execute=%v", insert, update, execute)
	}
	var functions int
	var definer, pinned bool
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*),bool_and(prosecdef),bool_and(proconfig=ARRAY['search_path=pg_catalog']) FROM pg_proc WHERE proname IN ('clear_mdm_ade_eligibility_for_serial','clear_mdm_ade_eligibility_on_assignment_change','clear_mdm_ade_eligibility_on_credential_change')`).Scan(&functions, &definer, &pinned); err != nil || functions != 3 || !definer || !pinned {
		t.Fatal("065 loss functions are not three pinned definers", functions, err)
	}
	var deferred int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname IN ('mdm_ade_eligibility_device_change','mdm_ade_eligibility_observation','mdm_ade_eligibility_assignment_receipt') AND tgdeferrable AND tginitdeferred`).Scan(&deferred); err != nil || deferred != 3 {
		t.Fatal("065 assignment loss triggers are not deferred to commit", deferred, err)
	}
}
