package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The Apple Business step (#367) starts at the exact 135 schema, widens the
// alarm kinds, adds the custody observation, the sync state, the organisation
// device observations and the activity record, and admits the two activity
// audit events. It keeps existing claims, matches a fresh install, grants no
// DELETE, and refuses a second resolution of an activity.
func TestAppleBusinessMigration136ExtendsExact135(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "136" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "135" {
		t.Fatal("136 requires immutable 135 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "226f825c7070f516548479de1645168ee0e68d1060b4ad8c064b1fe00516865f"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("136 predecessor is not the exact 135 schema")
	}
	if bytes.Contains(prior.SQL, []byte("apple_business_org_devices")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE apple_business_org_devices")) {
		t.Fatal("136 is not the Apple Business step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	expiry := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	if _, err = app.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'tls-chain',$2,'30d',clock_timestamp())`, uuid.New(), expiry); err != nil {
		t.Fatal(err)
	}
	if _, err = app.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'apple-business-api',$2,'30d',clock_timestamp())`, uuid.New(), expiry); err == nil {
		t.Fatal("135 already admits an Apple Business key claim")
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 136 catalog differs from a fresh install")
	}
	app = h.ApplicationPool()
	migration := h.MigrationPool()
	var carried int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='tls-chain' AND expires_at=$1`, expiry).Scan(&carried); err != nil || carried != 1 {
		t.Fatalf("135 claim carried=%d err=%v, want 1", carried, err)
	}
	user, activity := uuid.New(), uuid.New()
	if _, err = migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	type statement struct {
		sql  string
		args []any
	}
	for _, s := range []statement{
		{`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'apple-business-api',$2,'30d',clock_timestamp())`, []any{uuid.New(), expiry}},
		{`INSERT INTO apple_business_credential_observations(expires_at,observed_at) VALUES($1,clock_timestamp())`, []any{expiry}},
		{`UPDATE apple_business_credential_observations SET expires_at=$1`, []any{expiry.Add(time.Hour)}},
		{`INSERT INTO apple_business_sync_state(pass_generation) VALUES(1)`, nil},
		{`UPDATE apple_business_sync_state SET pass_generation=2,listing_complete_generation=2,listing_completed_at=clock_timestamp()`, nil},
		{`INSERT INTO apple_business_org_devices(org_device_id,serial_number,first_observed_at,listed_generation,listed_at) VALUES('dev-1','SER-A',clock_timestamp(),2,clock_timestamp())`, nil},
		{`UPDATE apple_business_org_devices SET activation_lock_locked=true,activation_lock_type='MDM',detail_observed_at=clock_timestamp()`, nil},
		{`INSERT INTO apple_business_activities(id,activity_type,mdm_server_id,device_count,requested_by_user_id,requested_at,outcome) VALUES($1,'ASSIGN_DEVICES','server-1',1,$2,clock_timestamp(),'pending')`, []any{activity, user}},
		{`INSERT INTO apple_business_activity_devices(activity_id,org_device_id) VALUES($1,'dev-1')`, []any{activity}},
		{`UPDATE apple_business_activities SET outcome='unknown',cause='upstream',resolved_at=clock_timestamp() WHERE id=$1`, []any{activity}},
		{`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.apple-business.activity-requested',$1,$2,clock_timestamp(),'{"schemaVersion":1,"activityType":"ASSIGN_DEVICES","deviceCount":1,"migrationDeadline":null}')`, []any{user, activity}},
		{`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.apple-business.activity-resolved',$1,$2,clock_timestamp(),'{"schemaVersion":1,"activityType":"ASSIGN_DEVICES","outcome":"unknown","cause":"upstream"}')`, []any{user, activity}},
	} {
		if _, err = app.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("%q: %v", s.sql, err)
		}
	}
	for _, s := range []statement{
		{`INSERT INTO apple_business_credential_observations(singleton,expires_at,observed_at) VALUES(false,$1,clock_timestamp())`, []any{expiry}},
		{`DELETE FROM apple_business_credential_observations`, nil},
		{`DELETE FROM apple_business_org_devices`, nil},
		{`DELETE FROM apple_business_activities`, nil},
		{`UPDATE apple_business_org_devices SET first_observed_at=clock_timestamp()`, nil},
		{`UPDATE apple_business_activities SET activity_type='CANCEL_MDM_MIGRATION'`, nil},
		// A lock type that contradicts the lock, and a lock without its read.
		{`UPDATE apple_business_org_devices SET activation_lock_locked=false,activation_lock_type='MDM'`, nil},
		{`INSERT INTO apple_business_org_devices(org_device_id,first_observed_at,activation_lock_locked) VALUES('dev-2',clock_timestamp(),false)`, nil},
		{`INSERT INTO apple_business_org_devices(org_device_id,first_observed_at) VALUES('..',clock_timestamp())`, nil},
		// A deadline activity without a deadline, and an assign without a server.
		{`INSERT INTO apple_business_activities(id,activity_type,mdm_server_id,device_count,requested_by_user_id,requested_at,outcome) VALUES($1,'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE','server-1',1,$2,clock_timestamp(),'pending')`, []any{uuid.New(), user}},
		{`INSERT INTO apple_business_activities(id,activity_type,device_count,requested_by_user_id,requested_at,outcome) VALUES($1,'ASSIGN_DEVICES',1,$2,clock_timestamp(),'pending')`, []any{uuid.New(), user}},
		{`INSERT INTO apple_business_activities(id,activity_type,device_count,requested_by_user_id,requested_at,outcome) VALUES($1,'RELEASE_DEVICES',1,$2,clock_timestamp(),'pending')`, []any{uuid.New(), user}},
		// Audit values outside the closed shape.
		{`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.apple-business.activity-requested',$1,$2,clock_timestamp(),'{"schemaVersion":1,"activityType":"ASSIGN_DEVICES","deviceCount":1,"migrationDeadline":null,"serial":"SER-A"}')`, []any{user, activity}},
		{`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.apple-business.activity-requested',$1,$2,clock_timestamp(),'{"schemaVersion":1,"activityType":"UPDATE_MDM_MIGRATION_DEADLINE","deviceCount":1,"migrationDeadline":null}')`, []any{user, activity}},
		{`INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.apple-business.activity-resolved',$1,clock_timestamp(),'{"schemaVersion":1,"activityType":"ASSIGN_DEVICES","outcome":"submitted","cause":null}')`, []any{activity}},
		{`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.apple-business.activity-resolved',$1,$2,clock_timestamp(),'{"schemaVersion":1,"activityType":"ASSIGN_DEVICES","outcome":"refused","cause":null}')`, []any{user, activity}},
	} {
		if _, err = app.Exec(ctx, s.sql, s.args...); err == nil {
			t.Fatalf("application role may run %q", s.sql)
		}
	}
	// The trigger refuses a second resolution even to the migration owner.
	if _, err = migration.Exec(ctx, `UPDATE apple_business_activities SET outcome='refused',cause='conflict' WHERE id=$1`, activity); err == nil {
		t.Fatal("a resolved activity was resolved again")
	}
}
