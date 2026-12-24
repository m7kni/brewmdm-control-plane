package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// 064 starts at the exact 063 schema. It projects mdm_enrolments.ade from the
// ADE bridge ledger through two definer triggers and withdraws the application
// role's INSERT privilege on ade; no existing row is backfilled.
func TestADEEligibilityProjectionMigration064ExtendsExact063(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "064" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "063" {
		t.Fatal("064 requires immutable 063 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("064 predecessor is not the exact 063 schema")
	}
	if bytes.Contains(prior.SQL, []byte("project_mdm_ade_enrolment_activation")) || !bytes.Contains(target.SQL, []byte("CREATE FUNCTION project_mdm_ade_enrolment_activation()")) {
		t.Fatal("064 is not the ADE eligibility projection step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	var before bool
	if err = app.QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT')`).Scan(&before); err != nil || !before {
		t.Fatal("063 premise changed: application INSERT of ade was expected", err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 064 catalog differs from a fresh install")
	}
	var insert, update, execute, other bool
	if err = app.QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT'),has_column_privilege('brewmdm_app','mdm_enrolments','ade','UPDATE'),
 has_function_privilege('brewmdm_app','project_mdm_ade_enrolment_activation()','EXECUTE') OR has_function_privilege('brewmdm_app','clear_mdm_ade_enrolment_projection()','EXECUTE'),
 (SELECT bool_and(has_column_privilege('brewmdm_app','mdm_enrolments',attname,'INSERT')) FROM pg_attribute WHERE attrelid='public.mdm_enrolments'::regclass AND attnum>0 AND NOT attisdropped AND attname<>'ade')`).Scan(&insert, &update, &execute, &other); err != nil {
		t.Fatal(err)
	}
	if insert || update || execute || !other {
		t.Fatalf("064 application privileges insert=%v update=%v execute=%v other-columns=%v", insert, update, execute, other)
	}
	var definer, pinned bool
	if err = h.MigrationPool().QueryRow(ctx, `SELECT bool_and(prosecdef),bool_and(proconfig=ARRAY['search_path=pg_catalog']) FROM pg_proc WHERE proname IN ('project_mdm_ade_enrolment_activation','clear_mdm_ade_enrolment_projection')`).Scan(&definer, &pinned); err != nil || !definer || !pinned {
		t.Fatal("064 projection functions are not pinned definers", err)
	}
}
