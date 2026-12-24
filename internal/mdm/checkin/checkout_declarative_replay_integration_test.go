package checkin

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

const checkoutDeclarativeChannel = "fixture-checkout-declarative-replay"

// A confirmed CheckOut removes every declaration from the device. When the
// same enrolment record is activated again from a fresh profile, the device
// is told to synchronise once, so its assigned declarations come back without
// an admin step. A renewal in place (no CheckOut) is pinned separately by
// TestReenrolmentDeclarativeManagementRedelivery and queues nothing.
func TestSignedCheckOutDeclarativeReplay(t *testing.T) {
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	old, _, enrolment := f.device(t, checkoutDeclarativeChannel)
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='26.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, checkoutDeclarativeChannel); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	owner := reenrolmentOwner(t, f)
	declaration, err := declarative.NewPostgresEngine(pool, false).Save(f.ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.checkout-activation", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false).Enable(f.ctx, owner, enrolment.String(), "checkout-ddm-enable")
	if err != nil || result.Status != 202 {
		t.Fatalf("enable status=%d err=%v", result.Status, err)
	}
	queued := func() (int, bool) {
		t.Helper()
		var count int
		var current bool
		if err := pool.QueryRow(f.ctx, `SELECT count(*),COALESCE(bool_and(coverage.authentication_generation IS NOT DISTINCT FROM device.authentication_generation),false)
FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
JOIN mdm_enrolments e ON e.id=q.enrolment_id JOIN mdm_devices device USING(device_channel_id)
LEFT JOIN mdm_automatic_declarative_sync_coverage coverage ON coverage.queue_id=q.id
WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeclarativeManagement'`, enrolment).Scan(&count, &current); err != nil {
			t.Fatal(err)
		}
		return count, current
	}
	requireSignedStatus(f.ctx, t, old, signedCheckOut(checkoutDeclarativeChannel), 200)
	fresh, _ := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, fresh, raceAuthenticate(checkoutDeclarativeChannel), 200)
	// A retried Authenticate before the first TokenUpdate keeps the owed sync.
	requireSignedStatus(f.ctx, t, fresh, raceAuthenticate(checkoutDeclarativeChannel), 200)
	if count, _ := queued(); count != 0 {
		t.Fatalf("DeclarativeManagement queued before the fresh enrolment was active: %d", count)
	}
	requireSignedStatus(f.ctx, t, fresh, raceToken(t, checkoutDeclarativeChannel, "new-signer"), 200)
	var current uuid.UUID
	var active, assigned, enabled bool
	if err := pool.QueryRow(f.ctx, `SELECT e.id,e.enabled AND NOT e.checked_out,EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE enrolment_id=e.id AND declaration_id=$2),EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=e.id) FROM mdm_enrolments e WHERE e.normalised_id=$1`, checkoutDeclarativeChannel, declaration).Scan(&current, &active, &assigned, &enabled); err != nil || current != enrolment || !active || !assigned || !enabled {
		t.Fatalf("fresh profile did not reactivate the same enrolment with its declarations: same=%v active=%v assigned=%v enabled=%v err=%v", current == enrolment, active, assigned, enabled, err)
	}
	count, forCurrent := queued()
	if count != 1 || !forCurrent {
		t.Fatalf("queued DeclarativeManagement=%d for the current generation=%v, want exactly one", count, forCurrent)
	}
	// A duplicate TokenUpdate does not queue a second synchronisation.
	requireSignedStatus(f.ctx, t, fresh, raceToken(t, checkoutDeclarativeChannel, "new-signer"), 200)
	if count, forCurrent = queued(); count != 1 || !forCurrent {
		t.Fatalf("duplicate TokenUpdate: queued DeclarativeManagement=%d for the current generation=%v, want exactly one", count, forCurrent)
	}
}
