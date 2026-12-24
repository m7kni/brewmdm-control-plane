package schema_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestPackageReleaseMinimumMigration280(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "280" })
	if index < 1 || current.Steps[index-1].ID != "279" || current.Steps[index].FromDigest != "addfdfb4a7ac9d8d92480d208f4bd4c0d468b8f842962db49099135c170c6740" {
		t.Fatal("missing package release minimum transition from 279 to 280")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	ctx := t.Context()
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	actor, item := seedCuratedPolicyItem(t, h)
	revision := uuid.New()
	app := h.ApplicationPool()
	if _, err := app.Exec(ctx, `INSERT INTO mdm_package_catalogue_revisions
 (id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at)
 VALUES($1,$2,1,sha256('package'),10,'1.0','1.0','EXAMPLE001','Example',sha256('leaf'),'sha256','policy.v1','flatpkg.v1',clock_timestamp(),$3,clock_timestamp())`, revision, item, actor); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	var unknown, mutable bool
	if err := app.QueryRow(ctx, `SELECT minimum_macos IS NULL AND minimum_macos_source IS NULL,
 has_column_privilege('mdm_package_catalogue_revisions','minimum_macos','UPDATE') OR
 has_column_privilege('mdm_package_catalogue_revisions','minimum_macos_source','UPDATE')
 FROM mdm_package_catalogue_revisions WHERE id=$1`, revision).Scan(&unknown, &mutable); err != nil {
		t.Fatal(err)
	}
	if !unknown || mutable {
		t.Fatalf("prior revision: unknown=%v app can update minimum=%v", unknown, mutable)
	}
}
