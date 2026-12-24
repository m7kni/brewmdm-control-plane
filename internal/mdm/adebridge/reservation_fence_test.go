package adebridge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// countLockWaiters counts backends of this database waiting on a heavyweight
// lock (a row lock wait is a tuple or transaction lock wait).
func countLockWaiters(ctx context.Context, t *testing.T, f *issuedFixture) int {
	t.Helper()
	var waiting int
	if err := f.h.MigrationPool().QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&waiting); err != nil {
		t.Fatal(err)
	}
	return waiting
}

// expiredPendingReservationFixture returns a fixture whose pending bridge is
// reserved just inside its deadline, after waiting until that deadline has
// passed: a reservation for SERIAL/UDID then expires it and succeeds rather
// than refusing early. The fixture has a retained lineage for UDID, so the
// reservation takes the device channel lock.
func expiredPendingReservationFixture(t *testing.T) (*issuedFixture, *ade.PreparedCredential, adesync.Binding) {
	t.Helper()
	f := newIssuedFixtureWithAge(t, 15*time.Minute-3*time.Second)
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	facts := p.Facts()
	for expired := false; !expired; {
		if err = f.h.MigrationPool().QueryRow(f.ctx, `SELECT clock_timestamp()>=pending_deadline FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if !expired {
			select {
			case <-f.ctx.Done():
				t.Fatal("pending expiry wait", f.ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	return f, p, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}
}

// waitLockWaitersOr waits until at least n backends of this database wait on
// a heavyweight lock, failing if ended delivers first.
func waitLockWaitersOr[T any](t *testing.T, f *issuedFixture, n int, what string, ended <-chan T) {
	t.Helper()
	for countLockWaiters(f.ctx, t, f) < n {
		select {
		case out := <-ended:
			t.Fatalf("%s ended before %d lock waiters: %+v", what, n, out)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// databaseDeadlocks reads PostgreSQL's 40P01 counter for this database.
func databaseDeadlocks(t *testing.T, f *issuedFixture) int64 {
	t.Helper()
	var n int64
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// requireNoDeadlockSince fails when PostgreSQL detected a deadlock in this
// database since before. A session reports its statistics within about a
// second of going idle, so the counter is watched for three seconds.
func requireNoDeadlockSince(t *testing.T, f *issuedFixture, before int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if n := databaseDeadlocks(t, f); n != before {
			t.Fatalf("deadlock: PostgreSQL detected %d deadlock(s) (40P01); the reservation held the device channel while queued at the sync-state gate", n-before)
		}
		if time.Now().After(deadline) {
			return
		}
		select {
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// BMC-0340: the reservation's fence must be
// its transaction's FIRST lock. A check-in H holds the fence and then wants
// the device channel; a writer W queues for the gate behind H; a reservation
// R for the same channel arrives. With the fence first, R queues at the gate
// holding nothing, H takes the channel and commits, then W, then R. Were the
// fence taken after the channel lock, R would hold the channel while queued
// behind W, W waits for H's shared gate and H waits for R's channel: a
// deadlock (40P01). All three must complete.
func TestPendingReservationFenceIsFirstLock(t *testing.T) {
	t.Parallel()
	f, p, binding := expiredPendingReservationFixture(t)
	ctx, facts := f.ctx, p.Facts()
	deadlocks := databaseDeadlocks(t, f)
	checkin, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = checkin.Rollback(context.Background()) })
	if err = adesync.HoldBridgeAssignmentFence(ctx, checkin, facts.ServerID); err != nil {
		t.Fatal(err)
	}
	writerStore, err := adesync.NewPostgresStore(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		written <- writerStore.SaveAssignment(ctx, binding, "profile", map[string]string{"OTHER": "FAILED"}, 1)
	}()
	waitLockWaitersOr(t, f, 1, "the assignment receipt writer", written)
	tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	type reserved struct {
		other []projection
		err   error
	}
	reservation := make(chan reserved, 1)
	go func() {
		other, err := f.core.beginPendingReservation(ctx, tx, p, "SERIAL", "UDID", "profile")
		reservation <- reserved{other, err}
	}()
	waitLockWaitersOr(t, f, 2, "the reservation", reservation)
	// The queued reservation must hold nothing, in particular not the device
	// channel the check-in is about to want.
	probe, err := f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var channelFree bool
	err = probe.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-device-channel/v1:UDID").Scan(&channelFree)
	_ = probe.Rollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !channelFree {
		t.Fatal("the reservation holds the device channel while it queues at the sync-state gate: its fence is not its first lock")
	}
	// The check-in now wants the device channel, as a check-in does after its
	// fence (owned_ade.go lockCheckinADE). With the channel held by a queued
	// reservation this is a cycle (check-in -> reservation -> writer ->
	// check-in). PostgreSQL either aborts one transaction (40P01) or, finding
	// only queue-order edges, moves the reservation ahead of the writer after
	// deadlock_timeout; the reservation then finishes while the check-in still
	// waits. Both are failures. All outcomes are collected before judging.
	channel := make(chan error, 1)
	go func() { channel <- mdmboundary.LockDeviceChannel(ctx, checkin, "UDID") }()
	var channelErr error
	select {
	case channelErr = <-channel:
	case out := <-reservation:
		// End its transaction so the check-in is not left waiting.
		_ = tx.Rollback(ctx)
		t.Fatalf("the reservation finished ahead of the queued writer while the check-in waited for its channel (err=%v)", out.err)
	}
	commitErr := channelErr
	if channelErr == nil {
		commitErr = checkin.Commit(ctx)
	} else {
		_ = checkin.Rollback(ctx)
	}
	writeErr := <-written
	out := <-reservation
	requireNoDeadlockSince(t, f, deadlocks)
	var pg *pgconn.PgError
	if errors.As(channelErr, &pg) && pg.Code == "40P01" {
		t.Fatal("deadlock (40P01) on the check-in's channel lock")
	}
	if commitErr != nil {
		t.Fatal("check-in", commitErr)
	}
	if writeErr != nil {
		t.Fatal("assignment receipt writer", writeErr)
	}
	if out.err != nil {
		t.Fatal("reservation", out.err)
	}
	if len(out.other) != 1 || out.other[0].state != "expired" {
		t.Fatalf("control: the reservation did not run to its pending cleanup: %+v", out.other)
	}
}

// BMC-0340: the profile reservation is a
// sync-state fence reader too. It must not be admitted to the sync-state row
// ahead of a sync or assignment writer that is already waiting for it, or a
// stream of overlapping reservations (one per ADE profile download) starves
// that writer as initial-window check-ins once did. A reader holds the fence,
// an assignment receipt writer queues behind it, and a reservation arrives:
// the reservation must queue too, and complete only after the writer.
func TestPendingReservationDoesNotOvertakeWaitingSyncWriter(t *testing.T) {
	t.Parallel()
	f, p, binding := expiredPendingReservationFixture(t)
	ctx, facts := f.ctx, p.Facts()
	writerStore, err := adesync.NewPostgresStore(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	holder, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Rollback(context.Background()) })
	if err = adesync.HoldBridgeAssignmentFence(ctx, holder, facts.ServerID); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		written <- writerStore.SaveAssignment(ctx, binding, "profile", map[string]string{"OTHER": "FAILED"}, 1)
	}()
	for countLockWaiters(ctx, t, f) < 1 {
		select {
		case err := <-written:
			t.Fatalf("the assignment receipt writer did not wait for the fence holder: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}

	tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	type reserved struct {
		other []projection
		err   error
	}
	reservation := make(chan reserved, 1)
	go func() {
		other, err := f.core.beginPendingReservation(ctx, tx, p, "SERIAL", "UDID", "profile")
		reservation <- reserved{other, err}
	}()
	for queued := false; !queued; {
		select {
		case out := <-reservation:
			t.Fatalf("a profile reservation arriving after a waiting sync-state writer was admitted ahead of it (err=%v): overlapping reservations starve the writer", out.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		default:
		}
		if queued = countLockWaiters(ctx, t, f) >= 2; !queued {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	// The reservation now waits at the gate behind the writer, so it is
	// admitted only after the writer has committed.
	if err = holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-written; err != nil {
		t.Fatal("assignment receipt writer", err)
	}
	out := <-reservation
	if out.err != nil {
		t.Fatal("reservation after the writer committed", out.err)
	}
	if len(out.other) != 1 || out.other[0].state != "expired" {
		t.Fatalf("control: the reservation did not run to its pending cleanup: %+v", out.other)
	}
}
