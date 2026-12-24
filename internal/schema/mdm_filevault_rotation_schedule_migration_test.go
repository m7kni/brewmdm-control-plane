package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 111 starts at the exact 110 schema and adds the scheduled FileVault rotation
// (BMC-0385): the per-document interval, the bounded alarm claims, the
// catalogued alarm notification and three closed audit facts. Existing audit
// facts are carried, a migrated catalog matches a fresh install, the
// application role cannot rewrite or delete an alarm claim, and the closed
// facts refuse any other shape.
func TestFileVaultRotationScheduleMigration111ExtendsExact110(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "111" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "110" {
		t.Fatal("111 requires immutable 110 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "22190ef7e36a497e043d5bef29449d6e20095f0bcfa87926eb155c0b169c6f70"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("111 predecessor is not the exact 110 schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_filevault_rotation_schedules")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_filevault_rotation_schedules")) {
		t.Fatal("111 is not the FileVault rotation schedule step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	device, subject := "filevault-schedule-migration", uuid.New()
	if _, err = h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'macos','Mac','macOS','27.0')`, device); err != nil {
		t.Fatal(err)
	}
	owner := uuid.New()
	if _, err = h.MigrationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	scheduled := `{"schemaVersion":1,"rotationId":"` + uuid.NewString() + `","fromGeneration":1,"intervalMonths":6}`
	if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',$1,clock_timestamp(),$2::jsonb)`, subject, scheduled); err == nil {
		t.Fatal("110 already admits a scheduled rotation fact")
	}
	// A 110 fact is carried through 111 on the same database.
	if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-requested',$1,$2,clock_timestamp(),$3::jsonb)`, owner, subject, `{"schemaVersion":1,"rotationId":"`+uuid.NewString()+`","fromGeneration":1}`); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 111 catalog differs from a fresh install")
	}
	app = h.ApplicationPool()
	var carried int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-requested'`).Scan(&carried); err != nil || carried != 1 {
		t.Fatalf("110 fact carried=%d err=%v, want 1", carried, err)
	}
	due := time.Date(2027, time.May, 1, 12, 0, 0, 0, time.UTC)
	enrolment := uuid.NewString()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',$1,clock_timestamp(),$2::jsonb)`, []any{subject, scheduled}},
		{`INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-alarm',$1,clock_timestamp(),$2::jsonb)`, []any{subject, `{"schemaVersion":1,"reason":"missed","enrolmentId":"` + enrolment + `","intervalMonths":6}`}},
		{`INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('mdm.filevault.rotation-schedule-set',$1,clock_timestamp(),$2::jsonb)`, []any{owner, `{"schemaVersion":1,"documentId":"` + uuid.NewString() + `","intervalMonths":null}`}},
		{`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at) VALUES($1,$2,$3,'missed',clock_timestamp())`, []any{uuid.New(), device, due}},
		{`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at) VALUES($1,$2,$3,'failed',clock_timestamp())`, []any{uuid.New(), device, due}},
	} {
		if _, err = app.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("%q: %v", statement.sql, err)
		}
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		// One claim per (device, due instant, kind), and only two kinds.
		{`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at) VALUES($1,$2,$3,'missed',clock_timestamp())`, []any{uuid.New(), device, due}},
		{`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at) VALUES($1,$2,$3,'late',clock_timestamp())`, []any{uuid.New(), device, due}},
		{`UPDATE mdm_filevault_rotation_alarms SET due_at=due_at+interval '1 day'`, nil},
		{`DELETE FROM mdm_filevault_rotation_alarms`, nil},
		// A scheduled fact has no user actor; a schedule-set fact has one.
		{`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',$1,$2,clock_timestamp(),$3::jsonb)`, []any{owner, subject, scheduled}},
		{`INSERT INTO audit_events(event_type,occurred_at,data) VALUES('mdm.filevault.rotation-schedule-set',clock_timestamp(),$1::jsonb)`, []any{`{"schemaVersion":1,"documentId":"` + uuid.NewString() + `","intervalMonths":3}`}},
		{`INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',$1,clock_timestamp(),$2::jsonb)`, []any{subject, `{"schemaVersion":1,"rotationId":"` + uuid.NewString() + `","fromGeneration":1,"intervalMonths":6,"prk":"x"}`}},
		{`INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',NULL,clock_timestamp(),$1::jsonb)`, []any{scheduled}},
	} {
		if _, err = app.Exec(ctx, statement.sql, statement.args...); err == nil {
			t.Fatalf("application role may run %q", statement.sql)
		}
	}
	var catalogued bool
	if err = app.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_event_catalogue WHERE event_type='mdm.filevault.rotation-alarm')`).Scan(&catalogued); err != nil || !catalogued {
		t.Fatalf("alarm notification catalogued=%v err=%v", catalogued, err)
	}
}
