package servicecert_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// installedInWindow saves the configuration, installs generation 1 on a Mac
// and moves it inside its renewal window.
func installedInWindow(t *testing.T, f *fixture) uuid.UUID {
	t.Helper()
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	first, _ := f.deliver(t, mac)
	f.result(t, mac, first, "Acknowledged")
	f.reconcile(t)
	f.age(t, "77 days")
	return mac
}

// installCommands counts the InstallProfile commands the device was sent.
func (f *fixture) sentInstalls(t *testing.T, enrolment uuid.UUID) int {
	t.Helper()
	var sent int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile' AND q.state IN ('in_flight','acknowledged')`, enrolment).Scan(&sent); err != nil {
		t.Fatal(err)
	}
	return sent
}

// Review r20607 (a): a renewal queued before the revocation is refused when
// the device fetches it; nothing is sent, the pair stays revoked and the
// sweep does not retry it.
func TestRevocationRefusesARenewalQueuedBeforeIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := installedInWindow(t, f)
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued = %d", queued)
	}
	revoked, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String())
	if err != nil || revoked.State != servicecert.StateRevoked {
		t.Fatalf("revocation with a renewal pending = %+v, %v", revoked, err)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, mac, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command != nil && reply.Command.RequestType == "InstallProfile" {
		t.Fatal("the revoked identity's renewal was sent")
	}
	if sent := f.sentInstalls(t, mac); sent != 1 {
		t.Fatalf("install commands sent = %d, want only generation 1", sent)
	}
	f.reconcile(t)
	f.age(t, "2 hours")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("refused renewal retried: %d", queued)
	}
	if state := f.state(t, mac); state.State != servicecert.StateRevoked || state.NextRetryAt != nil || state.RevokedAt == nil {
		t.Fatalf("after the refused renewal = %+v", state)
	}
}

// A renewal already sent when the revocation is recorded may still install;
// the pair stays revoked and is not renewed until the Owner delivers again.
func TestRevocationOutlivesARenewalAlreadySent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := installedInWindow(t, f)
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued = %d", queued)
	}
	renewal, _ := f.deliver(t, mac)
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); err != nil {
		t.Fatal(err)
	}
	f.result(t, mac, renewal, "Acknowledged")
	f.reconcile(t)
	if state := f.state(t, mac); state.State != servicecert.StateRevoked || state.Generation != 2 || state.RevokedAt == nil {
		t.Fatalf("after the in-flight renewal installed = %+v", state)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_deliveries SET outcome_at=outcome_at-interval '77 days' WHERE enrolment_id=$1 AND generation=2`, mac); err != nil {
		t.Fatal(err)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("revoked pair renewed after an in-flight renewal: %d", queued)
	}
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
		t.Fatalf("second revocation while the pair stands revoked = %v", err)
	}
}

// Review r20607 (b): a revocation that commits while the sweep waits for the
// pair's target lock, after its candidate scan, holds the renewal back.
func TestRevocationCommittedDuringTheSweepQueuesNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := installedInWindow(t, f)
	var configuration uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_service_certificate_configurations WHERE slug='lab-network'`).Scan(&configuration); err != nil {
		t.Fatal(err)
	}
	// The test transaction holds the target lock Revoke takes and records
	// the revocation under it, as Revoke does.
	tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{mac}}); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		queued int
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		queued, err := f.service.Reconcile(f.ctx)
		done <- outcome{queued, err}
	}()
	// Wait until the sweep is blocked on the target lock, past its scan.
	deadline := time.Now().Add(30 * time.Second)
	for {
		var waiting int
		// The application role sees its own sessions' wait events.
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND datname=current_database() AND usename=current_user`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case result := <-done:
			t.Fatalf("sweep finished without waiting for the target lock: %+v", result)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the sweep never waited for the target lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_service_certificate_revocations(id,configuration_id,enrolment_id,generation,recorded_by_user_id,recorded_at)
SELECT $1,$2,$3,1,u.id,clock_timestamp() FROM users u ORDER BY u.id LIMIT 1`, uuid.New(), configuration, mac); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	result := <-done
	if result.err != nil || result.queued != 0 {
		t.Fatalf("sweep after a concurrent revocation = %+v", result)
	}
	var pending int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1 AND reason='renewal'`, mac).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("renewal rows = %d, %v", pending, err)
	}
}

// Review r20607 m1: an Owner delivery after a revocation that fails shows its
// own actionable failure, not revoked, and is not retried automatically.
func TestAFailedRedeliveryAfterRevocationShowsItsFailure(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := installedInWindow(t, f)
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	redelivery, _ := f.deliver(t, mac)
	f.scepError(t, mac, redelivery, 22005)
	f.reconcile(t)
	if state := f.state(t, mac); state.State != servicecert.StateIssuerUnavailable || state.NextRetryAt != nil || state.RevokedAt == nil {
		t.Fatalf("failed redelivery after revocation = %+v", state)
	}
	f.age(t, "2 hours")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("failed redelivery after revocation retried: %d", queued)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	again, _ := f.deliver(t, mac)
	f.result(t, mac, again, "Error")
	f.reconcile(t)
	if state := f.state(t, mac); state.State != servicecert.StateInstallFailed {
		t.Fatalf("device-refused redelivery after revocation = %+v", state)
	}
}

// Review r20607b m1: Revoke takes the enrolment's target mutation lock, the
// one Deliver and the renewal sweep take, so it waits while another
// transaction holds it and records only after that transaction ends.
func TestRevokeWaitsForTheTargetLock(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := installedInWindow(t, f)
	tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{mac}}); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		delivery servicecert.Delivery
		err      error
	}
	done := make(chan outcome, 1)
	go func() {
		delivery, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String())
		done <- outcome{delivery, err}
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var waiting int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND datname=current_database() AND usename=current_user`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case result := <-done:
			t.Fatalf("revocation finished while the target lock was held: %+v", result)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the revocation never waited for the target lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var recorded int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_service_certificate_revocations WHERE enrolment_id=$1`, mac).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatalf("revocation recorded while the target lock was held: %d, %v", recorded, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	result := <-done
	if result.err != nil || result.delivery.State != servicecert.StateRevoked {
		t.Fatalf("revocation after the lock was released = %+v", result)
	}
}
