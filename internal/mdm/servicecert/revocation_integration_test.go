package servicecert_test

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// BMC-0206.07 AC2: an Owner records that the CA revoked a device's installed
// certificate. The state reads revoked with when it was recorded, the sweep
// stops renewing that generation, the fact is audited value-free, and a new
// delivery installs a fresh certificate that renews normally again.
func TestRevocationIsRecordedAndStopsRenewal(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	other := f.enrol(t, "mac-other", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
		t.Fatalf("revocation with nothing installed = %v", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	first, _ := f.deliver(t, mac)
	f.result(t, mac, first, "Acknowledged")
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", other.String(), false); err != nil {
		t.Fatal(err)
	}

	// An Admin may record a revocation, but an Operator cannot.
	if _, err := f.service.Revoke(f.ctx, f.session(t, authz.Operator), "lab-network", mac.String()); !errors.Is(err, servicecert.ErrForbidden) {
		t.Fatalf("Operator revocation = %v", err)
	}
	if _, err := f.service.Revoke(f.ctx, f.owner, "missing", mac.String()); !errors.Is(err, servicecert.ErrNotFound) {
		t.Fatalf("unknown configuration = %v", err)
	}
	revoked, err := f.service.Revoke(f.ctx, f.session(t, authz.Admin), "lab-network", mac.String())
	if err != nil || revoked.State != servicecert.StateRevoked || revoked.RevokedAt == nil || revoked.RenewalDueAt != nil || revoked.InstalledAt == nil {
		t.Fatalf("revocation = %+v, %v", revoked, err)
	}
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
		t.Fatalf("second revocation = %v", err)
	}
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", other.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
		t.Fatalf("revocation of a pending install = %v", err)
	}
	var facts int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM audit_events WHERE event_type='mdm.service-certificate.revocation-recorded' AND data->>'enrolmentId'=$1 AND (data->'generation')='1'::jsonb`, mac.String()).Scan(&facts); err != nil || facts != 1 {
		t.Fatalf("revocation facts = %d, %v", facts, err)
	}

	// Inside the window, past expiry and after a retry interval, the revoked
	// generation is never renewed automatically.
	f.age(t, "77 days")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("revoked certificate renewed: %d", queued)
	}
	f.age(t, "20 days")
	if state := f.state(t, mac); state.State != servicecert.StateRevoked || state.NextRetryAt != nil {
		t.Fatalf("revoked past expiry = %+v", state)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("revoked certificate renewed after expiry: %d", queued)
	}

	// The Owner delivers again: the new certificate is in service and renews.
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	second, _ := f.deliver(t, mac)
	f.result(t, mac, second, "Acknowledged")
	f.reconcile(t)
	if state := f.state(t, mac); state.State != servicecert.StateInstalled || state.RevokedAt != nil || state.Generation != 2 {
		t.Fatalf("after a new delivery = %+v", state)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_deliveries SET outcome_at=outcome_at-interval '77 days' WHERE enrolment_id=$1 AND generation=2`, mac); err != nil {
		t.Fatal(err)
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("new certificate not renewed: %d", queued)
	}
	f.assertNoCanary(t, "final")
}
