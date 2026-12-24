package schema_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// 066 starts at the exact 065 schema. It adds the token row's org_id, keys the
// 065 credential clear's renewal branch on the same server and org_id, makes
// the credential trigger fire on an org_id change, and grants the application
// role only the column UPDATE its token upsert needs.
func TestADEEligibilityRenewalMigration066ExtendsExact065(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "066" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "065" {
		t.Fatal("066 requires immutable 065 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("066 predecessor is not the exact 065 schema")
	}
	renewal := []byte("CREATE OR REPLACE FUNCTION clear_mdm_ade_eligibility_on_credential_change()")
	if !bytes.Contains(prior.SQL, []byte("CREATE FUNCTION clear_mdm_ade_eligibility_on_credential_change()")) || bytes.Contains(prior.SQL, renewal) || !bytes.Contains(target.SQL, renewal) {
		t.Fatal("066 is not the ADE eligibility renewal step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	privileges := func() (insert, update, execute bool) {
		t.Helper()
		if err := app.QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT'),has_column_privilege('brewmdm_app','mdm_enrolments','ade','UPDATE'),
 has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_for_serial(text,text,boolean,text,boolean)','EXECUTE')
 OR has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_assignment_change()','EXECUTE')
 OR has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_credential_change()','EXECUTE')`).Scan(&insert, &update, &execute); err != nil {
			t.Fatal(err)
		}
		return insert, update, execute
	}
	if insert, update, execute := privileges(); insert || update || execute {
		t.Fatal("065 premise changed: the application role was expected to hold no ade write or clear EXECUTE")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 066 catalog differs from a fresh install")
	}
	if insert, update, execute := privileges(); insert || update || execute {
		t.Fatalf("066 application privileges insert=%v update=%v execute=%v", insert, update, execute)
	}
	var definer, pinned, renews bool
	if err = h.MigrationPool().QueryRow(ctx, `SELECT prosecdef,proconfig=ARRAY['search_path=pg_catalog'],prosrc LIKE '%OLD.org_id=NEW.org_id%' FROM pg_proc WHERE proname='clear_mdm_ade_eligibility_on_credential_change'`).Scan(&definer, &pinned, &renews); err != nil || !definer || !pinned || !renews {
		t.Fatal("066 credential clear is not the pinned definer with the renewal branch", definer, pinned, renews, err)
	}
	var orgUpdate bool
	var whenOrg string
	if err = h.MigrationPool().QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_instance_credentials','org_id','UPDATE'),pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname='mdm_ade_eligibility_credential_change'`).Scan(&orgUpdate, &whenOrg); err != nil || !orgUpdate || !strings.Contains(whenOrg, "old.org_id") && !strings.Contains(whenOrg, "OLD.org_id") {
		t.Fatal("066 org_id: the upsert needs the column UPDATE and the trigger must fire on a change of it", orgUpdate, whenOrg, err)
	}
	var triggers int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname IN ('mdm_ade_eligibility_credential_change','mdm_ade_eligibility_credential_removal') AND tgfoid='clear_mdm_ade_eligibility_on_credential_change()'::regprocedure`).Scan(&triggers); err != nil || triggers != 2 {
		t.Fatal("066 credential triggers no longer call the replaced function", triggers, err)
	}
}
