package fingerprinttest_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMigration243AdmitsOnlyValueFreeCatalogueRename(t *testing.T) {
	ctx := t.Context()
	target, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	step := -1
	for i, m := range target.Steps {
		if m.ID == "243" {
			step = i
			break
		}
	}
	if step < 0 {
		t.Fatal("migration 243 missing")
	}
	prior := fingerprinttest.SnapshotSource(t, target, step)
	if step+1 < len(target.Steps) {
		target = fingerprinttest.SnapshotSource(t, target, step+1)
	}
	h := testdb.Start(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	owner, item, session, agent := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	const insert = `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at)
VALUES ($1,$2,$3,$4::jsonb,clock_timestamp())`
	const rename = "mdm.package-catalogue.item-renamed"
	creation := `{"schemaVersion":1,"itemId":"` + item.String() + `","sessionId":"` + session.String() + `","installerIdentifier":"com.example.fixture.pkg","publisherTeamId":"FIXTURE123","targetBundleIdentifier":"com.example.fixture"}`
	browser := `{"schemaVersion":1,"itemId":"` + item.String() + `","sessionId":"` + session.String() + `"}`
	credential := `{"schemaVersion":1,"itemId":"` + item.String() + `","agentCredentialId":"` + agent.String() + `"}`
	if _, err := app.Exec(ctx, insert, "mdm.package-catalogue.item-created", owner, item, creation); err != nil {
		t.Fatalf("seed existing catalogue fact: %v", err)
	}
	checkConstraint := func(label, want string, err error) {
		t.Helper()
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "23514" || (want != "" && pgerr.ConstraintName != want) {
			t.Fatalf("%s: expected check violation (%s), got %v", label, want, err)
		}
	}
	_, err = app.Exec(ctx, insert, rename, owner, item, browser)
	checkConstraint("rename before migration", "", err)

	fingerprinttest.Apply(ctx, t, h, target)
	var canRename, canPromote, canChangeIdentity, canUpdateTable bool
	if err := app.QueryRow(ctx, `SELECT
 has_column_privilege('mdm_package_catalogue_items','display_name','UPDATE'),
 has_column_privilege('mdm_package_catalogue_items','active_revision_id','UPDATE'),
 has_column_privilege('mdm_package_catalogue_items','installer_identifier','UPDATE'),
 has_table_privilege('mdm_package_catalogue_items','UPDATE')`).Scan(&canRename, &canPromote, &canChangeIdentity, &canUpdateTable); err != nil {
		t.Fatal(err)
	}
	if !canRename || !canPromote || canChangeIdentity || canUpdateTable {
		t.Fatalf("catalogue UPDATE privileges: rename=%t promote=%t identity=%t table=%t", canRename, canPromote, canChangeIdentity, canUpdateTable)
	}
	var slots int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_filevault_agent_reveal_approvals`).Scan(&slots); err != nil || slots != 0 {
		t.Fatalf("new approval table: rows=%d err=%v, want empty and readable", slots, err)
	}
	for _, payload := range []string{browser, credential} {
		if _, err := app.Exec(ctx, insert, rename, owner, item, payload); err != nil {
			t.Fatalf("write value-free rename after migration: %v", err)
		}
	}
	var kept int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.item-created' AND actor_user_id=$1 AND subject_id=$2 AND data=$3::jsonb`, owner, item, creation).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("existing catalogue fact: count=%d err=%v, want one unchanged row", kept, err)
	}
	const closed = "audit_events_mdm_package_catalogue_check"
	_, err = app.Exec(ctx, insert, rename, owner, item, browser[:len(browser)-1]+`,"displayName":"must not be audited"}`)
	checkConstraint("name in rename fact", closed, err)
	_, err = app.Exec(ctx, insert, rename, owner, item, browser[:len(browser)-1]+`,"agentCredentialId":"`+agent.String()+`"}`)
	checkConstraint("two attribution origins", closed, err)
	_, err = app.Exec(ctx, insert, rename, owner, uuid.New(), browser)
	checkConstraint("wrong item subject", closed, err)
	_, err = app.Exec(ctx, insert, rename, nil, item, browser)
	checkConstraint("no user actor", closed, err)
	_, err = app.Exec(ctx, insert, "mdm.package-catalogue.item-created", owner, item, browser)
	checkConstraint("creation still requires identity", closed, err)
	_, err = app.Exec(ctx, insert, "mdm.package-catalogue.unrecognised", owner, item, browser)
	checkConstraint("catalogue namespace still closed", "", err)
}
