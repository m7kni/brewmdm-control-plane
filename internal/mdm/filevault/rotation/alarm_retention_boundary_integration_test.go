package rotation_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
)

// Maintenance must actually delete obsolete rows, not merely return success.
// The pre-retention implementation compiles this proof and leaves the old row.
func TestAlarmRetentionSweepCalendarAndDatabaseAge(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`UPDATE mdm_filevault_prk_escrow SET accepted_at='2024-01-31 23:30:00+00' WHERE device_channel_id=$1`, x.device)
	protected, old, recent := uuid.New(), uuid.New(), uuid.New()
	// Independent expected date: UTC month-end clamps to leap day, not March 2.
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms VALUES
 ($1,$4,'2024-02-29 23:30:00+00','missed',clock_timestamp()-make_interval(days=>$5)-interval '1 minute'),
 ($2,$4,'2000-01-01 UTC','missed',clock_timestamp()-make_interval(days=>$5)-interval '1 minute'),
 ($3,$4,'2000-01-02 UTC','missed',clock_timestamp()-make_interval(days=>$5)+interval '1 minute')`, protected, old, recent, x.device, limits.AlarmRetentionDays())
	// Exercise a non-UTC session through the real application pool. The setting
	// applies to all connections in this dedicated test pool, not just one lease.
	config := x.h.ApplicationPool().Config()
	config.ConnConfig.RuntimeParams["timezone"] = "Pacific/Auckland"
	pool, err := pgxpool.NewWithConfig(x.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err = rotation.SweepSchedule(x.ctx, pool, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   uuid.UUID
		want bool
	}{{protected, true}, {old, false}, {recent, true}} {
		var exists bool
		if err := pool.QueryRow(x.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotation_alarms WHERE id=$1)`, tc.id).Scan(&exists); err != nil || exists != tc.want {
			t.Fatalf("alarm %s retained=%v want=%v err=%v", tc.id, exists, tc.want, err)
		}
	}
}

func TestAlarmRetentionConcurrentSweepAndScheduleFlapping(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.schedule(1)
	x.age("13 months")
	x.exec(`UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, x.enrolment)
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	obsolete := uuid.New()
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms VALUES($1,$2,'2000-01-01 UTC','failed',clock_timestamp()-make_interval(days=>$3)-interval '1 hour')`, obsolete, x.device, limits.AlarmRetentionDays())
	// Both public passes may select the same alarm and cleanup candidates.
	start := make(chan struct{})
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { <-start; _, err := rotation.SweepSchedule(x.ctx, x.h.ApplicationPool(), true); done <- err }()
	}
	close(start)
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-x.ctx.Done():
			t.Fatal(x.ctx.Err())
		}
	}
	assertFacts := func(want int) {
		t.Helper()
		var claims, facts, outboxes int
		err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT
   (SELECT count(*) FROM mdm_filevault_rotation_alarms WHERE device_channel_id=$1),
   (SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-alarm'),
   (SELECT count(*) FROM outbox_events o JOIN audit_events a ON o.payload->>'auditEventId'=a.id::text WHERE o.topic='audit.event-recorded' AND a.event_type='mdm.filevault.rotation-alarm')`, x.device).Scan(&claims, &facts, &outboxes)
		if err != nil || claims != want || facts != want || outboxes != want {
			t.Fatalf("claims/facts/outboxes=%d/%d/%d want=%d err=%v", claims, facts, outboxes, want, err)
		}
	}
	assertFacts(1)
	// Make dedupe evidence older than retention, then really clear/re-add and
	// lengthen/restore policy. No fixture deletion of claims or audit events.
	x.exec(`UPDATE mdm_filevault_rotation_alarms SET recorded_at=clock_timestamp()-make_interval(days=>$2)-interval '1 hour' WHERE device_channel_id=$1`, x.device, limits.AlarmRetentionDays())
	x.exec(`DELETE FROM mdm_filevault_rotation_schedules WHERE document_id=$1`, x.document())
	x.sweep(true)
	assertFacts(1)
	for _, step := range []struct{ months, want int }{{1, 1}, {2, 2}, {1, 2}} {
		x.schedule(step.months)
		// Space no-op examinations without changing the alarm or custody evidence.
		x.exec(`UPDATE mdm_filevault_rotation_sweep_marks SET examined_at=clock_timestamp()-$2::interval WHERE device_channel_id=$1`, x.device, (limits.Retry() * 2).String())
		x.exec(`UPDATE mdm_filevault_rotation_schedules SET set_at=clock_timestamp()-make_interval(days=>$2)-interval '1 hour' WHERE document_id=$1`, x.document(), limits.OverdueDaysValue())
		x.sweep(true)
		assertFacts(step.want)
	}
	assertFacts(2)
}
