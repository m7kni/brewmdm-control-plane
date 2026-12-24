package schema_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestPackageShortVersionFillIsIsolatedAndOnce(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, currentSchemaCached(t))
	app := h.ApplicationPool()
	actor, item := seedCuratedPolicyItem(t, h)
	definitions := uuid.New()
	mustExec(ctx, t, app, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route)
 VALUES($1,'Definitions','example.definitions','EXAMPLE001',NULL,NULL,$2,now(),'definitions')`, definitions, actor)
	admit := func(parent uuid.UUID, number int, approved bool) uuid.UUID {
		t.Helper()
		id := uuid.New()
		var files any
		if parent == definitions {
			files = reviewedDefinitionTree(`,"uid":0,"gid":0,"mode":493`)
		}
		mustExec(ctx, t, app, `INSERT INTO mdm_package_catalogue_revisions
 (id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at,definition_files)
 VALUES($1,$2,$3,sha256(uuid_send($1)),10,'1',CASE WHEN $6::jsonb IS NULL THEN '1' END,'EXAMPLE001','Example',
 sha256('leaf'),'sha256','test','test',now(),$4,now(),CASE WHEN $5 THEN $4::uuid END,CASE WHEN $5 THEN now() END,$6)`,
			id, parent, number, actor, approved, files)
		return id
	}
	const fill = `UPDATE mdm_package_catalogue_revisions SET target_short_version='1.2' WHERE id=$1`
	refused := func(name, stmt string, id uuid.UUID) {
		t.Helper()
		_, err := app.Exec(ctx, stmt, id)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%s: expected check violation, got %v", name, err)
		}
	}
	approved := admit(item, 1, true)
	pending := admit(item, 2, false)
	retired := admit(item, 3, true)
	blocked := admit(item, 4, true)
	definition := admit(definitions, 1, true)
	mustExec(ctx, t, app, `UPDATE mdm_package_catalogue_revisions SET retired_at=now() WHERE id=$1`, retired)
	refused("change approval with version", `UPDATE mdm_package_catalogue_revisions SET target_short_version='1.2',approved_at=approved_at+interval '1 second' WHERE id=$1`, approved)
	refused("retire with version", `UPDATE mdm_package_catalogue_revisions SET target_short_version='1.2',retired_at=now() WHERE id=$1`, approved)
	refused("retired revision", fill, retired)
	refused("definitions", fill, definition)
	refused("repeat approval", `UPDATE mdm_package_catalogue_revisions SET approved_at=approved_at+interval '1 second' WHERE id=$1`, approved)
	mustExec(ctx, t, app, fill, approved)
	refused("replace version", `UPDATE mdm_package_catalogue_revisions SET target_short_version='2' WHERE id=$1`, approved)
	refused("clear version", `UPDATE mdm_package_catalogue_revisions SET target_short_version=NULL WHERE id=$1`, approved)
	mustExec(ctx, t, app, fill, pending)
	mustExec(ctx, t, app, `UPDATE mdm_package_catalogue_revisions SET approved_by_user_id=$2,approved_at=now() WHERE id=$1`, pending, actor)
	mustExec(ctx, t, app, `UPDATE mdm_package_catalogue_items SET retired_at=now() WHERE id=$1`, item)
	refused("retired parent", fill, blocked)
}
