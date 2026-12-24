package servicecert_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

func TestCancelledServiceCertificateDeliverySettlesAndAllowsRedelivery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	enrolment := f.enrol(t, "cancel-service-certificate", "macos", "Mac", "macOS")
	const slug = "cancel-network"
	if _, err := f.service.Save(f.ctx, f.owner, slug, servicecert.Input{
		Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, slug, enrolment.String(), false); err != nil {
		t.Fatal(err)
	}
	first, _ := f.deliver(t, enrolment)
	f.result(t, enrolment, first, "NotNow")
	pool := f.h.ApplicationPool()
	cancel := mdmcommand.NewCancellation(pool, audit.NewPostgresAppender())
	if count, err := cancel.Cancel(f.ctx, f.owner, enrolment, uuid.MustParse(first)); err != nil || count != 1 {
		t.Fatalf("withdraw deferred service certificate: count=%d err=%v", count, err)
	}

	// List uses the live outcome before any writer has settled it. Do not
	// let the assertion mask a second failure in the writer's settlement.
	if state := f.state(t, enrolment); state.State != servicecert.StateInstallFailed || state.InstalledAt != nil {
		t.Errorf("live cancellation reads as %q (installed: %t), want failed without installed evidence", state.State, state.InstalledAt != nil)
	}
	next, err := f.service.Deliver(f.ctx, f.owner, slug, enrolment.String(), false)
	if err != nil || next.Generation != 2 || next.State != servicecert.StateInstallPending || next.InstalledAt != nil {
		t.Fatalf("redelivery after cancellation: generation=%d state=%q installed=%t err=%v", next.Generation, next.State, next.InstalledAt != nil, err)
	}
	var outcome string
	var recordedAtCancellation, issuerFault bool
	if err := pool.QueryRow(f.ctx, `SELECT d.outcome,COALESCE(d.outcome_at=q.updated_at,false),d.issuer_fault
FROM mdm_service_certificate_deliveries d JOIN mdm_enrolment_queue q ON q.id=d.queue_id
WHERE d.enrolment_id=$1 AND d.command_uuid=$2 AND q.state='cancelled'`, enrolment, first).Scan(&outcome, &recordedAtCancellation, &issuerFault); err != nil {
		t.Fatal(err)
	}
	if outcome != "failed" || !recordedAtCancellation || issuerFault {
		t.Fatalf("settled outcome=%q at cancellation=%t issuer fault=%t", outcome, recordedAtCancellation, issuerFault)
	}
}

func TestDirectCertificateChecksTheRequesterOnEachSend(t *testing.T) {
	for _, repeat := range []bool{false, true} {
		f := newFixture(t)
		enrolment := f.enrol(t, "direct-certificate", "macos", "Mac", "macOS")
		const slug = "direct-network"
		if _, err := f.service.Save(f.ctx, f.owner, slug, servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Deliver(f.ctx, f.owner, slug, enrolment.String(), false); err != nil {
			t.Fatal(err)
		}
		if repeat {
			f.deliver(t, enrolment)
		}
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, f.owner.UserID); err != nil {
			t.Fatal(err)
		}
		reply, err := f.queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || reply.Command != nil {
			t.Errorf("repeat=%t sent=%t err=%v", repeat, reply.Command != nil, err)
		}
		var closed bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND closed_reason='requester-ended')`, enrolment).Scan(&closed); err != nil || !closed {
			t.Errorf("closed=%t err=%v", closed, err)
		}
	}
}
