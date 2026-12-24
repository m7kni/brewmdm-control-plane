package rotation_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
)

// This is deliberately an application-role proof. It fails without the
// separately integrated DELETE grant; the fixture's admin pool only seeds data.
func TestAlarmRetentionProtectsIntervalsAndBoundsObsoleteRows(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	minimum, maximum := limits.IntervalMonthsBounds()
	// All intervals and both kinds survive even without a schedule and while
	// inactive. Old protected rows precede obsolete rows in scan order.
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 SELECT gen_random_uuid(),p.device_channel_id,(p.accepted_at AT TIME ZONE 'UTC'+make_interval(months=>m)) AT TIME ZONE 'UTC',k,clock_timestamp()-make_interval(days=>$4*2)
 FROM mdm_filevault_prk_escrow p CROSS JOIN generate_series($2::integer,$3::integer) m CROSS JOIN unnest(ARRAY['missed','failed']) k WHERE p.device_channel_id=$1 AND p.state='current'`, x.device, minimum, maximum, limits.AlarmRetentionDays())
	x.exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, x.enrolment)
	// Impossible old due instants are obsolete; one more than a full page
	// proves that the cap is deleted rows, not devices.
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 SELECT gen_random_uuid(),$1,timestamptz '2000-01-01 UTC'+n*interval '1 second','missed',clock_timestamp()-make_interval(days=>$3)-interval '1 hour' FROM generate_series(1,$2::integer) n`, x.device, limits.AlarmRetentionBound()+1, limits.AlarmRetentionDays())
	recent := uuid.New()
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms VALUES($1,$2,'1999-01-01 UTC','failed',clock_timestamp())`, recent, x.device)
	for pass, want := range []int64{limits.AlarmRetentionBound(), 1, 0} {
		got, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits)
		if err != nil || got != want {
			t.Fatalf("pass %d: deleted %d want %d err=%v", pass, got, want, err)
		}
	}
	var count int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_filevault_rotation_alarms WHERE device_channel_id=$1`, x.device).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if want := 2*(maximum-minimum+1) + 1; count != want {
		t.Fatalf("remaining=%d want protected plus recent=%d", count, want)
	}
	_, err = x.h.ApplicationPool().Exec(x.ctx, `UPDATE mdm_filevault_rotation_alarms SET recorded_at=clock_timestamp() WHERE id=$1`, recent)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("application UPDATE: want insufficient_privilege 42501, got %v", err)
	}
}

func TestAlarmRetentionProtectsUnresolvedReferences(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	minimum, maximum := limits.IntervalMonthsBounds()
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 SELECT gen_random_uuid(),p.device_channel_id,(p.accepted_at AT TIME ZONE 'UTC'+make_interval(months=>m)) AT TIME ZONE 'UTC','failed',clock_timestamp()-make_interval(days=>$4)-interval '1 hour'
 FROM mdm_filevault_prk_escrow p CROSS JOIN generate_series($2::integer,$3::integer) m WHERE p.device_channel_id=$1 AND p.state='current'`, x.device, minimum, maximum, limits.AlarmRetentionDays())
	// Only the unresolved reference now protects this old generation.
	x.exec(`UPDATE mdm_filevault_prk_escrow SET state='previous' WHERE device_channel_id=$1 AND state='current'`, x.device)
	for _, state := range []string{"queued", "in_flight", "awaiting_confirmation", "unknown_outcome"} {
		x.exec(`UPDATE mdm_filevault_rotations SET state=$2 WHERE id=$1`, receipt.RotationID, state)
		n, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits)
		if err != nil || n != 0 {
			t.Fatalf("%s reference: deleted=%d err=%v", state, n, err)
		}
	}
	x.exec(`UPDATE mdm_filevault_rotations SET state='failed' WHERE id=$1`, receipt.RotationID)
	n, err := rotation.PruneAlarms(x.ctx, x.h.ApplicationPool(), limits)
	if err != nil || n != int64(maximum-minimum+1) {
		t.Fatalf("terminal reference: deleted=%d err=%v", n, err)
	}
}

// A real maintenance pass must wait on custody, then observe the generation
// transition committed by the holder rather than trust its advisory selection.
func TestAlarmRetentionRechecksSelectedIDs(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	minimum, _ := limits.IntervalMonthsBounds()
	id := uuid.New()
	x.exec(`INSERT INTO mdm_filevault_rotation_alarms(id,device_channel_id,due_at,alarm_kind,recorded_at)
 SELECT $1,$2::varchar,(accepted_at AT TIME ZONE 'UTC'+make_interval(months=>$3)) AT TIME ZONE 'UTC','missed',clock_timestamp()-make_interval(days=>$4)-interval '1 hour' FROM mdm_filevault_prk_escrow WHERE device_channel_id=$2 AND state='current'`, id, x.device, minimum, limits.AlarmRetentionDays())
	x.exec(`UPDATE mdm_filevault_prk_escrow SET state='previous' WHERE device_channel_id=$1`, x.device)
	tx, err := x.h.MigrationPool().Begin(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(x.ctx) }()
	var holder int
	if err = tx.QueryRow(x.ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+x.device).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := rotation.SweepSchedule(x.ctx, x.h.ApplicationPool(), true); done <- err }()
	// Observe an actual PostgreSQL lock waiter, not a goroutine-start signal.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		var waiting bool
		if err = x.h.MigrationPool().QueryRow(x.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("maintenance returned before custody wait: %v", err)
		case <-deadline.C:
			t.Fatal("maintenance did not wait on custody")
		case <-ticker.C:
		}
	}
	if _, err = tx.Exec(x.ctx, `UPDATE mdm_filevault_prk_escrow SET state='current' WHERE device_channel_id=$1 AND state='previous'`, x.device); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(x.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-x.ctx.Done():
		t.Fatal(x.ctx.Err())
	}
	var retained bool
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotation_alarms WHERE id=$1)`, id).Scan(&retained); err != nil || !retained {
		t.Fatalf("new current generation claim retained=%v err=%v", retained, err)
	}
}
