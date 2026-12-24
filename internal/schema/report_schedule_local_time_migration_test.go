package schema_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The report local time step (#1701) is found by what it does, so renumbering
// it does not change this test. Upgrading a populated predecessor keeps every
// schedule, recipient and next run as an interval schedule, admits the local
// timing shapes, and equals a fresh install.
func TestReportScheduleLocalTimeMigrationKeepsIntervalSchedules(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return strings.Contains(string(step.SQL), "ADD COLUMN schedule_kind text NOT NULL DEFAULT 'interval'")
	})
	if index < 0 {
		t.Fatal("the report local time migration is missing")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	user, identity, schedule := uuid.New(), uuid.New(), uuid.New()
	due := time.Date(2025, time.March, 30, 1, 30, 0, 0, time.UTC)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,created_at)
VALUES($1,$2,1,$3,$4,$5,$6,'active',clock_timestamp())`, []any{identity, user, make([]byte, 32), make([]byte, 12), []byte("encrypted"), make([]byte, 16)}},
		{`INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,lease_generation,lease_until)
VALUES($1,$2,5400,3600,$3,$4,$4,7,$3)`, []any{schedule, user, due, due.Add(-time.Hour)}},
		{`INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'software-inventory')`, []any{schedule}},
		{`INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, []any{schedule, identity}},
	} {
		if _, err := migration.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	before := "SELECT to_jsonb(s)::text FROM report_schedules s WHERE id=$1"
	after := "SELECT (to_jsonb(s) - ARRAY['schedule_kind','local_time','local_weekday','time_zone'])::text FROM report_schedules s WHERE id=$1"
	var priorRow, row string
	if err := migration.QueryRow(ctx, before, schedule).Scan(&priorRow); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	if err := migration.QueryRow(ctx, after, schedule).Scan(&row); err != nil || row != priorRow {
		t.Fatalf("existing schedule became %s, %v; want %s", row, err, priorRow)
	}
	var kind string
	var local bool
	var recipients int
	if err := app.QueryRow(ctx, `SELECT schedule_kind, local_time IS NOT NULL OR local_weekday IS NOT NULL OR time_zone IS NOT NULL,
 (SELECT count(*) FROM report_schedule_recipients r WHERE r.schedule_id=s.id AND r.email_identity_id=$2) FROM report_schedules s WHERE id=$1`, schedule, identity).Scan(&kind, &local, &recipients); err != nil || kind != "interval" || local || recipients != 1 {
		t.Fatalf("existing schedule is %q, local %v, recipients %d: %v", kind, local, recipients, err)
	}
	if _, err := app.Exec(ctx, `UPDATE report_schedules SET schedule_kind='weekly', local_time='09:00', local_weekday=1, time_zone='Europe/London', cadence_seconds=604800 WHERE id=$1`, schedule); err != nil {
		t.Fatalf("the application cannot move a schedule to a local time: %v", err)
	}
	for _, bad := range []string{"schedule_kind='daily'", "local_time=NULL", "local_weekday=NULL", "local_weekday=7", "time_zone=NULL", "schedule_kind='interval'", "schedule_kind='monthly'"} {
		if _, err := app.Exec(ctx, "UPDATE report_schedules SET "+bad+" WHERE id=$1", schedule); err == nil {
			t.Errorf("a weekly schedule accepted %s", bad)
		}
	}
}
