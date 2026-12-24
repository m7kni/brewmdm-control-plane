package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	softwareAssignmentStep        = "303"
	softwareAssignmentPredecessor = "d149e4ba168474615094e91536dbb36e65b137080e31fc4a638ac709261e2c05"
)

// The upgrade (#4673) admits the two assignment kinds. A key follows its
// assignment to the row that replaces it, and is given up only after withdrawal.
func TestFleetConfigSoftwareAssignmentsMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == softwareAssignmentStep })
	if index < 1 || current.Steps[index].FromDigest != softwareAssignmentPredecessor {
		t.Fatalf("missing software assignment transition %s", softwareAssignmentStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	migration, app := h.MigrationPool(), h.ApplicationPool()
	code := func(name, want, sql string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, sql, args...)
		got := ""
		var failure *pgconn.PgError
		if errors.As(err, &failure) {
			got = failure.Code
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want {
			t.Fatalf("%s: code %q, want %q: %v", name, got, want, err)
		}
	}
	bound := func(key string) string {
		t.Helper()
		var id string
		if err := app.QueryRow(ctx, `SELECT coalesce((SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key=$1),'')`, key).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	actor, group, item, unit, token, receipt := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, migration, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, migration, `WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Office',1,$2,now(),now()) RETURNING id,name
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,name,sha256('fixture members'),$2,now() FROM seeded`, group, actor)
	mustExec(ctx, t, migration, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,delivery_route,created_by_user_id,created_at)
 VALUES($1,'Editor','com.example.editor','EXAMPLE001','com.example.editor','CFBundleShortVersionString','command',$2,now())`, item, actor)
	mustExec(ctx, t, migration, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture','{"id":"fixture","metadata":"fixture","name":"fixture"}')`, unit)
	mustExec(ctx, t, app, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'fixture',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, actor)
	mustExec(ctx, t, app, `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt)
 SELECT $1,sha256('a'),sha256('a'),$2,'fleet-config:apply',$3,instance_id,$4,sha256('a'),sha256('a'),sha256('a'),now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton`, receipt, token, actor, strings.Repeat("a", 40))

	const (
		assignPackage = `INSERT INTO mdm_package_catalogue_assignments(id,item_id,target_kind,group_id,version_policy,created_by_user_id,created_at) VALUES($1,$2,'group',$3,'follow-approved',$4,now())`
		endPackage    = `UPDATE mdm_package_catalogue_assignments SET withdrawn_by_user_id=$2,withdrawn_at=now() WHERE id=$1`
		assignApp     = `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,'1234567890','STDQ',$3,$4,now())`
		endApp        = `UPDATE mdm_apps_books_group_assignments SET removed_at=now() WHERE id=$1`
		bind          = `INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id) VALUES($1,$2,$3,$4)`
		record        = `INSERT INTO fleet_config_apply_mutations(receipt_id,ordinal,resource_key,kind,action,resource_id,resulting_revision,after_sha256) VALUES($1,$2,'fixture',$3,'create',gen_random_uuid(),1,sha256('after'))`
		release       = `SELECT fleet_config_release_assignment($1,$2::uuid)`
	)
	oldPackage, oldApp := uuid.New(), uuid.New()
	mustExec(ctx, t, app, assignPackage, oldPackage, item, group, actor)
	mustExec(ctx, t, app, assignApp, oldApp, unit, group, actor)
	code("package key before the upgrade", "23514", bind, "office-editor", "package_assignment", oldPackage, receipt)
	code("App Store change before the upgrade", "23514", record, receipt, 1, "AppStoreAssignment")

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	code("package change", "", record, receipt, 1, "PackageAssignment")
	code("App Store change", "", record, receipt, 2, "AppStoreAssignment")
	code("unknown kind", "23514", record, receipt, 3, "Other")
	code("package key", "", bind, "office-editor", "package_assignment", oldPackage, receipt)
	code("App Store key", "", bind, "office-notes", "app_store_assignment", oldApp, receipt)
	code("release a live package assignment", "23503", release, "package_assignment", oldPackage)
	code("release a live App Store assignment", "23503", release, "app_store_assignment", oldApp)
	code("release a group", "22023", release, "group", group)

	newPackage, newApp := uuid.New(), uuid.New()
	code("withdraw the package", "", endPackage, oldPackage, actor)
	code("withdraw the app", "", endApp, oldApp)
	if bound("office-editor") != oldPackage.String() || bound("office-notes") != oldApp.String() {
		t.Fatal("a withdrawal moved a key")
	}
	code("replace the package", "", assignPackage, newPackage, item, group, actor)
	code("replace the app", "", assignApp, newApp, unit, group, actor)
	if bound("office-editor") != newPackage.String() || bound("office-notes") != newApp.String() {
		t.Fatal("a key did not follow its assignment")
	}
	code("withdraw the app again", "", endApp, newApp)
	code("release the app", "", release, "app_store_assignment", newApp)
	code("release it twice", "P0002", release, "app_store_assignment", newApp)
	code("withdraw the package again", "", endPackage, newPackage, actor)
	code("release the package", "", release, "package_assignment", newPackage)
	if bound("office-editor") != "" || bound("office-notes") != "" {
		t.Fatal("a released assignment kept its key")
	}
}
