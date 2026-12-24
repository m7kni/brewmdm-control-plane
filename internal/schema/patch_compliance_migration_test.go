package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The patch compliance step (#1569) is found by its own header comment, so
// the proof follows it when the root renumbers it at landing.
const patchComplianceMigrationMarker = "-- Patch compliance (#1569)."

// The step admits the patch-compliance report to schedules, the overdue
// notification to advisory events and a graded severity to detections. An
// upgrade keeps every existing schedule, event and transition, refuses what it
// refused before, and matches a fresh schema.
func TestPatchComplianceMigrationKeepsHistoryAndAdmitsTheNewVocabulary(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte(patchComplianceMigrationMarker))
	})
	if index < 0 {
		t.Fatal("the patch compliance migration is missing")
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
	app := h.ApplicationPool()
	now := time.Now().UTC()
	owner, device, schedule, refresh := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{owner}},
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id) VALUES($1,'mac','test','active',$2,$3)`, []any{device, now, owner}},
		{`INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,86400,86400,$3,$3,$3)`, []any{schedule, owner, now}},
		{`INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'compliance-posture')`, []any{schedule}},
		{`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',$2,$2,$2)`, []any{refresh, now}},
		{`INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'vulnerability.critical-found',NULL,$3)`, []any{uuid.New(), refresh, now}},
		{`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at) VALUES($1,$2,'formula','homebrew/core','curl','OSV-A','detected','["8.0"]',$3)`, []any{refresh, device, now}},
	} {
		if _, err := app.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed predecessor %q: %v", statement.sql, err)
		}
	}
	refused := func(sql string, args ...any) {
		t.Helper()
		var pgErr *pgconn.PgError
		if _, err := app.Exec(ctx, sql, args...); !errors.As(err, &pgErr) || (pgErr.Code != "23514" && pgErr.Code != "42703" && pgErr.Code != "23503" && pgErr.Code != "23505") {
			t.Fatalf("%q was not refused: %v", sql, err)
		}
	}
	scheduleNewType := `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'patch-compliance')`
	overdueEvent := `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'vulnerability.remediation-overdue',NULL,clock_timestamp())`
	refused(scheduleNewType, schedule)
	refused(overdueEvent, uuid.New(), refresh)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	var types, events, legacy, catalogued int
	if err := app.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM report_schedule_types WHERE schedule_id=$1 AND report_type='compliance-posture'),
		(SELECT count(*) FROM advisory_notification_events WHERE event_type='vulnerability.critical-found'),
		(SELECT count(*) FROM advisory_finding_transitions WHERE advisory_id='OSV-A' AND severity IS NULL),
		(SELECT count(*) FROM notification_event_catalogue WHERE event_type='vulnerability.remediation-overdue')`, schedule).Scan(&types, &events, &legacy, &catalogued); err != nil {
		t.Fatal(err)
	}
	if types != 1 || events != 1 || legacy != 1 || catalogued != 1 {
		t.Fatalf("after upgrade: schedule types %d, events %d, legacy transitions %d, catalogue %d", types, events, legacy, catalogued)
	}
	if _, err := app.Exec(ctx, scheduleNewType, schedule); err != nil {
		t.Fatalf("upgraded schema refuses a patch-compliance schedule: %v", err)
	}
	if _, err := app.Exec(ctx, overdueEvent, uuid.New(), refresh); err != nil {
		t.Fatalf("upgraded schema refuses the overdue notification: %v", err)
	}
	refused(overdueEvent, uuid.New(), refresh)
	refused(`INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'vulnerability.remediation-overdue','osv',clock_timestamp())`, uuid.New(), refresh)
	refused(`INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'patch-deadlines')`, schedule)
	if _, err := app.Exec(ctx, `INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,severity) VALUES($1,$2,'formula','homebrew/core','curl','OSV-B','detected','["8.0"]',clock_timestamp(),'critical')`, refresh, device); err != nil {
		t.Fatalf("upgraded schema refuses a graded detection: %v", err)
	}
	refused(`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,severity) VALUES($1,$2,'formula','homebrew/core','curl','OSV-C','detected','["8.0"]',clock_timestamp(),'CRITICAL')`, refresh, device)
}
