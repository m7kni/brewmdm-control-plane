package fleetconfig

import (
	"errors"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestGitPackagePrerequisiteMustBeAnApp(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	h := testdb.StartWithSchema(t, source)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES (gen_random_uuid(),'active') RETURNING id),
		actor AS (
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id)
 INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route)
 SELECT gen_random_uuid(),name,installer,'EXAMPLE001',bundle,CASE WHEN bundle IS NOT NULL THEN 'CFBundleVersion' END,actor.id,now(),route
 FROM actor CROSS JOIN (VALUES ('Tool','com.example.tool.pkg','com.example.tool','command'),
 ('Helper','com.example.helper.pkg','com.example.helper','command'),
 ('Files','com.example.files.pkg',NULL,'definitions')) AS fixture(name,installer,bundle,route)`); err != nil {
		t.Fatal(err)
	}
	resolve := func(prerequisite string) error {
		var target softwareTarget
		_, err := target.resolvePackage(ctx, transactionQueryer{tx: tx}, "tool", gitPackageSpec{
			InstallerIdentifier: "com.example.tool.pkg", VersionPolicy: "follow-approved", PrerequisiteInstallerIdentifier: prerequisite,
		})
		return err
	}
	if err := resolve("com.example.helper.pkg"); err != nil {
		t.Fatalf("app prerequisite: %v", err)
	}
	var refusal GitReferenceRefusal
	if err := resolve("com.example.files.pkg"); !errors.As(err, &refusal) {
		t.Fatalf("definition prerequisite: got %v, want a reference refusal", err)
	}
}
