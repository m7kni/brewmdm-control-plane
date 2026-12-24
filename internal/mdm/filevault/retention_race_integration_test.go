package filevault

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// retentionRaceFixture is a device whose retention clock has run out and whose
// enrolment is not active, so a sweep that sees it will shred every escrow row.
func retentionRaceFixture(t *testing.T) *repairFixture {
	t.Helper()
	f := newRepairFixture(t)
	for _, prk := range []string{"ABCD-EFGH-IJKL-MNOP-QRST-UVWX", "BCDE-FGHI-JKLM-NOPQ-RSTU-VWXY", "CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ"} {
		f.first(prk)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=clock_timestamp()-interval '91 days' WHERE device_channel_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	// Disabled but not checked out: the state a TokenUpdate can re-enable.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	return f
}

// reactivation is the check-in TokenUpdate transaction: it takes the device
// channel lifecycle lock, then optionally the FileVault custody lock as the
// ingestion path does, upserts the enrolment enabled, and holds that state
// uncommitted until the test commits it.
type reactivation struct {
	f  *repairFixture
	tx pgx.Tx
}

func beginReactivation(f *repairFixture) *reactivation {
	f.t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return &reactivation{f: f, tx: tx}
}

func (r *reactivation) lockChannel() {
	r.f.t.Helper()
	if err := mdmboundary.LockDeviceChannel(r.f.ctx, r.tx, r.f.device); err != nil {
		r.f.t.Fatal(err)
	}
}

func (r *reactivation) lockCustody() {
	r.f.t.Helper()
	if _, err := r.tx.Exec(r.f.ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+r.f.device); err != nil {
		r.f.t.Fatal(err)
	}
}

func (r *reactivation) enable() {
	r.f.t.Helper()
	now := pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	_, err := mdmdb.New(r.f.h.ApplicationPool()).WithTx(r.tx).UpsertMDMEnrolmentTokenUpdate(r.f.ctx, mdmdb.UpsertMDMEnrolmentTokenUpdateParams{
		ID: pgtype.UUID{Bytes: r.f.enrolment, Valid: true}, NormalisedID: r.f.device, DeviceChannelID: r.f.device,
		EnrolmentType: "device", Topic: pgtype.Text{String: "topic", Valid: true}, PushMagic: pgtype.Text{String: "magic", Valid: true},
		TokenHex: pgtype.Text{String: "00", Valid: true}, LastSeenAt: now, AccessRights: []byte("[]"), ServerCapabilities: []byte("[]"),
		DdmClientCapabilities: []byte("{}"), UpdatedAt: now,
	})
	if err != nil {
		r.f.t.Fatal(err)
	}
}

func (r *reactivation) commit() {
	r.f.t.Helper()
	if err := r.tx.Commit(r.f.ctx); err != nil {
		r.f.t.Fatal(err)
	}
}

type sweepResult struct {
	count int
	err   error
}

func startSweep(f *repairFixture) <-chan sweepResult {
	done := make(chan sweepResult, 1)
	go func() {
		count, err := SweepRetiredPRKs(f.ctx, f.h.ApplicationPool(), time.Now().UTC(), 10)
		done <- sweepResult{count, err}
	}()
	return done
}

// waitBlocked returns true once want backends wait on a lock, false if the
// sweep finished first or the wait ran out.
func waitBlocked(f *repairFixture, done <-chan sweepResult, want int) (bool, *sweepResult) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case result := <-done:
			return false, &result
		default:
		}
		if f.count(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND pid<>pg_backend_pid()`) >= want {
			return true, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.t.Fatalf("no backend reached a lock wait: want %d", want)
	return false, nil
}

func receive(f *repairFixture, done <-chan sweepResult) sweepResult {
	f.t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(20 * time.Second):
		f.t.Fatal("sweep did not finish: possible deadlock")
		return sweepResult{}
	}
}

func escrowRows(f *repairFixture) int {
	f.t.Helper()
	return f.count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, f.device)
}

// TestRetentionSweepWaitsForDeviceChannelLifecycle: a sweep that starts while a
// TokenUpdate is re-activating the Mac must wait for it, then see the enrolment enabled and keep every key. Without the
// device-channel lock the sweep reads the not-yet-committed enrolment as
// inactive and shreds the returning Mac's recovery keys.
func TestRetentionSweepWaitsForDeviceChannelLifecycle(t *testing.T) {
	t.Parallel()
	f := retentionRaceFixture(t)
	update := beginReactivation(f)
	update.lockChannel()
	update.enable()

	done := startSweep(f)
	blocked, early := waitBlocked(f, done, 1)
	update.commit()
	if !blocked {
		t.Fatalf("sweep ran past a re-activation holding the device-channel lock: count=%d err=%v rows now=%d", early.count, early.err, escrowRows(f))
	}
	result := receive(f, done)
	if result.err != nil {
		t.Fatal(result.err)
	}
	if result.count != 0 {
		t.Fatalf("sweep shredded %d keys of a returning Mac", result.count)
	}
	if rows := escrowRows(f); rows != 3 {
		t.Fatalf("escrow rows=%d, want 3", rows)
	}
	var retained *time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT retained_after_unenrolment_since FROM mdm_filevault_status WHERE device_channel_id=$1`, f.device).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if retained != nil {
		t.Fatalf("retention clock still running for an active enrolment: %v", retained)
	}
	if shreds := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.filevault.prk-shredded'`, fileVaultDeviceSubject(f.device)); shreds != 0 {
		t.Fatalf("shred audits=%d", shreds)
	}
}

// The re-activation takes the channel lock first and the custody lock second,
// as check-in and ingestion do. A sweep arriving between the two must queue
// behind the channel lock without deadlocking.
func TestSweepAfterChannelLockBeforeCustodyLockDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	f := retentionRaceFixture(t)
	update := beginReactivation(f)
	update.lockChannel()

	done := startSweep(f)
	if blocked, early := waitBlocked(f, done, 1); !blocked {
		t.Fatalf("sweep did not wait for the device-channel lock: %+v", *early)
	}
	update.lockCustody()
	update.enable()
	update.commit()

	result := receive(f, done)
	if result.err != nil {
		t.Fatal(result.err)
	}
	if result.count != 0 || escrowRows(f) != 3 {
		t.Fatalf("count=%d rows=%d", result.count, escrowRows(f))
	}
}

// The sweep holds both locks while a row lock held elsewhere stalls it, and a
// re-activation arrives meanwhile. Both must finish: the sweep first, since it
// owns the channel lock, then the re-activation.
func TestSweepHoldingBothLocksDoesNotDeadlockWithReactivation(t *testing.T) {
	t.Parallel()
	f := retentionRaceFixture(t)
	hold, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Rollback(context.Background()) })
	if _, err = hold.Exec(f.ctx, `SELECT 1 FROM mdm_filevault_status WHERE device_channel_id=$1 FOR UPDATE`, f.device); err != nil {
		t.Fatal(err)
	}

	done := startSweep(f)
	if blocked, early := waitBlocked(f, done, 1); !blocked {
		t.Fatalf("sweep did not stall on the status row: %+v", *early)
	}
	reactivated := make(chan error, 1)
	go func() {
		update := beginReactivation(f)
		update.lockChannel()
		update.lockCustody()
		update.enable()
		reactivated <- update.tx.Commit(f.ctx)
	}()
	if blocked, early := waitBlocked(f, done, 2); !blocked {
		t.Fatalf("re-activation did not wait for the sweep: %+v", *early)
	}
	if err = hold.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	result := receive(f, done)
	if result.err != nil {
		t.Fatal(result.err)
	}
	select {
	case err = <-reactivated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("re-activation did not finish: possible deadlock")
	}
	// The sweep ran wholly before the Mac returned, so it is the retention
	// clock, not the race, that shredded: the enrolment ends up enabled.
	if f.count(`SELECT count(*) FROM mdm_enrolments WHERE id=$1 AND enabled`, f.enrolment) != 1 {
		t.Fatal("re-activation did not commit")
	}
}
