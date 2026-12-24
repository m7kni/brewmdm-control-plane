package fingerprinttest_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCatalogueRetirementMigrationPreservesExactCustody(t *testing.T) {
	ctx := t.Context()
	target, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	const priorDigest = "0749b115f8d427df59c001a207f169fcab8b921302474aaa83d8c31f5c34991b"
	index := slices.IndexFunc(target.Steps, func(step appschema.Step) bool { return step.ID == "246" })
	if index < 0 || target.Steps[index].FromDigest != priorDigest {
		t.Fatal("migration 246 is not anchored to its exact predecessor")
	}
	prior := fingerprinttest.SnapshotSource(t, target, index)
	if index+1 < len(target.Steps) {
		target = fingerprinttest.SnapshotSource(t, target, index+1)
	}
	h := testdb.Start(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	migration, app := h.MigrationPool(), h.ApplicationPool()
	actor, item, revision, session, credential, use := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, []any{actor}},
		{`INSERT INTO mdm_package_catalogue_items (id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,
 target_version_field,created_by_user_id,created_at) VALUES ($1,'Example Tool','com.example.tool.pkg','FIXTURE123','com.example.tool',
 'CFBundleShortVersionString',$2,now())`, []any{item, actor}},
		{`INSERT INTO mdm_package_catalogue_revisions (id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,
 signer_team_id,signer_common_name,signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,
 verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
 VALUES ($1,$2,1,sha256('package'::bytea),4096,'1','1','FIXTURE123','Example Signer',sha256('signer'::bytea),
 'sha256','1','1',now(),$3,now(),$3,now())`, []any{revision, item, actor}},
		{`UPDATE mdm_package_catalogue_items SET active_revision_id=$2 WHERE id=$1`, []any{item, revision}},
		{`INSERT INTO mdm_package_catalogue_promotions (id,item_id,revision_id,promoted_by_user_id,promoted_at)
 VALUES (gen_random_uuid(),$1,$2,$3,now())`, []any{item, revision, actor}},
	} {
		if _, err := migration.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatal(err)
		}
	}
	base := fmt.Sprintf(`{"schemaVersion":1,"itemId":%q`, item)
	browser := base + fmt.Sprintf(`,"sessionId":%q}`, session)
	agent := base + fmt.Sprintf(`,"revisionId":%q,"agentCredentialId":%q,"agentUseId":%q}`, revision, credential, use)
	insertAudit := func(event, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES ($1,$2,$3,now(),$4::jsonb)`, event, actor, item, data)
		return err
	}
	check := func(label, constraint string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || constraint != "" && pgErr.ConstraintName != constraint {
			t.Fatalf("%s: expected check violation (%s), got %v", label, constraint, err)
		}
	}
	const itemEvent = "mdm.package-catalogue.item-retired"
	const revisionEvent = "mdm.package-catalogue.revision-retired"
	const renameEvent = "mdm.package-catalogue.item-renamed"
	const legacyCheck = "audit_events_mdm_package_catalogue_check"
	const retirementCheck = "audit_events_mdm_package_catalogue_retirement_check"
	for event, data := range map[string]string{itemEvent: browser, revisionEvent: agent} {
		check("retirement on predecessor", "", insertAudit(event, data))
	}
	if err := insertAudit(renameEvent, browser); err != nil {
		t.Fatal(err)
	}
	catalogue := func() string {
		t.Helper()
		var data string
		if err := app.QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(i) - 'retired_at',to_jsonb(r) - 'retired_at',to_jsonb(p),to_jsonb(a))::text
 FROM mdm_package_catalogue_items i JOIN mdm_package_catalogue_revisions r ON r.id=i.active_revision_id
 JOIN mdm_package_catalogue_promotions p ON p.item_id=i.id AND p.revision_id=r.id
 JOIN audit_events a ON a.subject_id=i.id AND a.event_type=$2 WHERE i.id=$1`, item, renameEvent).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := catalogue()
	fingerprinttest.Apply(ctx, t, h, target)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalogue schema differs from fresh installation")
	}
	if after := catalogue(); after != before {
		t.Fatal("migration changed pre-existing catalogue or audit history")
	}
	var live, exactGrants bool
	if err := app.QueryRow(ctx, `SELECT i.retired_at IS NULL AND r.retired_at IS NULL,
 has_column_privilege('mdm_package_catalogue_items','display_name','UPDATE')
 AND has_column_privilege('mdm_package_catalogue_items','active_revision_id','UPDATE')
 AND has_column_privilege('mdm_package_catalogue_items','retired_at','UPDATE')
 AND NOT has_column_privilege('mdm_package_catalogue_items','installer_identifier','UPDATE')
 AND has_column_privilege('mdm_package_catalogue_revisions','approved_at','UPDATE')
 AND has_column_privilege('mdm_package_catalogue_revisions','retired_at','UPDATE')
 AND NOT has_column_privilege('mdm_package_catalogue_revisions','package_size','UPDATE')
 AND has_table_privilege('mdm_package_catalogue_one_off_deliveries','SELECT')
 AND has_table_privilege('mdm_package_catalogue_one_off_deliveries','INSERT')
 AND NOT has_table_privilege('mdm_package_catalogue_one_off_deliveries','UPDATE, DELETE')
 FROM mdm_package_catalogue_items i JOIN mdm_package_catalogue_revisions r ON r.id=i.active_revision_id WHERE i.id=$1`, item).Scan(&live, &exactGrants); err != nil || !live || !exactGrants {
		t.Fatalf("catalogue migration: old intent live=%t, narrow grants=%t, err=%v", live, exactGrants, err)
	}
	for event, data := range map[string]string{itemEvent: browser, revisionEvent: agent, renameEvent: browser} {
		if err := insertAudit(event, data); err != nil {
			t.Fatalf("valid %s fact refused: %v", event, err)
		}
	}
	check("rename still closed", legacyCheck, insertAudit(renameEvent, browser[:len(browser)-1]+`,"displayName":"not audit data"}`))
	check("retirement with digest", retirementCheck, insertAudit(itemEvent, browser[:len(browser)-1]+`,"packageSha256":"not audit data"}`))
	check("revision retirement without revision", retirementCheck, insertAudit(revisionEvent, browser))
	check("agent retirement without use", retirementCheck, insertAudit(itemEvent, base+fmt.Sprintf(`,"agentCredentialId":%q}`, credential)))
	check("null audit field", retirementCheck, insertAudit(itemEvent, base+`,"sessionId":null}`))

	const retireRevision = `UPDATE mdm_package_catalogue_revisions SET retired_at=now() WHERE id=$1`
	_, err = app.Exec(ctx, retireRevision, revision)
	check("retirement leaving the active pointer", "", err)
	if _, err := app.Exec(ctx, `UPDATE mdm_package_catalogue_items SET active_revision_id=NULL WHERE id=$1`, item); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, retireRevision, revision); err != nil {
		t.Fatal(err)
	}
	_, err = app.Exec(ctx, `UPDATE mdm_package_catalogue_revisions SET retired_at=NULL WHERE id=$1`, revision)
	check("clearing revision retirement", "", err)
	_, err = app.Exec(ctx, `UPDATE mdm_package_catalogue_items SET active_revision_id=$2 WHERE id=$1`, item, revision)
	check("promoting an already-retired revision", "", err)
}
