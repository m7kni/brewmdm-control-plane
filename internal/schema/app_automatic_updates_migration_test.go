package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	automaticUpdatesStep        = "302"
	automaticUpdatesPredecessor = "867130b1a5967c3e70b370bdcc9aa118d3b953a5e43dadb48c971f13dd13d258"
)

// Existing assignments become always on, while an app a device already has
// keeps its published revision: a revision can make the device remove the app
// and its data.
func TestAppAutomaticUpdatesMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == automaticUpdatesStep })
	if index < 1 || current.Steps[index].FromDigest != automaticUpdatesPredecessor {
		t.Fatalf("missing app automatic updates transition %s", automaticUpdatesStep)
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

	admin := h.AdminPool()
	user, unit, group := uuid.New(), uuid.New(), uuid.New()
	declaration, revision := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		mustExec(ctx, t, admin, sql, args...)
	}
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user)
	enrolment := uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id) VALUES('automatic-updates-device')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,'automatic-updates-device','automatic-updates-device','device')`, enrolment)
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'automatic-updates-fixture','{}')`, unit)
	// A group and its first revision name each other, so they need one transaction.
	if err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'updates',0,$2,clock_timestamp(),clock_timestamp())`, group, user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'updates',$2,$3,clock_timestamp())`, group, bytes.Repeat([]byte{1}, 32), user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, group)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,'123456','STDQ',$3,$4,clock_timestamp())`, uuid.New(), unit, group, user)
	exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at) VALUES($1,$2,'123456','STDQ',$3,$4,clock_timestamp())`, uuid.New(), unit, enrolment, user)
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed','app.brewmdm.managed-app.fixture')`, declaration)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"AppStoreID":"123456"}')`, revision, declaration)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declaration, enrolment)
	const publishedSQL = `SELECT (SELECT jsonb_agg(to_jsonb(d)) FROM mdm_declarations d)::text||(SELECT jsonb_agg(to_jsonb(r)) FROM mdm_declaration_revisions r)::text`
	var before, after string
	if err := admin.QueryRow(ctx, publishedSQL).Scan(&before); err != nil {
		t.Fatal(err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	if err := admin.QueryRow(ctx, publishedSQL).Scan(&after); err != nil || after != before {
		t.Fatalf("the migration changed a published app: %v\n%s\n%s", err, before, after)
	}
	for _, table := range []string{"mdm_apps_books_group_assignments", "mdm_apps_books_enrolment_assignments"} {
		var choice string
		if err := admin.QueryRow(ctx, `SELECT automatic_updates FROM `+table).Scan(&choice); err != nil || choice != "always-on" {
			t.Errorf("%s: existing assignment is %q: %v", table, choice, err)
		}
		if _, err := admin.Exec(ctx, `UPDATE `+table+` SET automatic_updates='sometimes'`); err == nil {
			t.Errorf("%s stored an unknown choice", table)
		}
	}
}
