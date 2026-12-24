package servicecert_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// BMC-0206.07 AC2 (CodeRabbit round 1): the issuer cause is recorded when a
// failed delivery settles, so it survives the device's command result. The
// queue drops that result when the device channel re-enrols.
func TestIssuerFaultSurvivesTheDevicesCommandResult(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	first, _ := f.deliver(t, mac)
	f.scepError(t, mac, first, 22005)
	f.reconcile(t)
	// Re-enrolment clears the device's queue (ClearMDMQueueForAuthenticate),
	// and its command results with it.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, mac); err != nil {
		t.Fatal(err)
	}
	if _, state := f.stateJSON(t, mac); state["state"] != "issuer-unavailable" {
		t.Fatalf("after the command result is gone = %v", state)
	}
}
