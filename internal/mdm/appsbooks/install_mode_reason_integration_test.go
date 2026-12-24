package appsbooks

import (
	"testing"

	"github.com/google/uuid"
)

// A declared install whose new mode cannot be planned keeps the old one, and
// both reads say why.
func TestARefusedModeChangeSaysWhy(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, true)
	f.edit(t, "required")
	f.pass(t)
	published, _, _ := f.managedDeclaration(t)
	licence := func(assigned bool) {
		f.exec(t, `UPDATE mdm_apps_books_assignments SET assigned=$2,unassigned_at=CASE WHEN $2 THEN NULL ELSE clock_timestamp() END,grace_until=CASE WHEN $2 THEN NULL ELSE clock_timestamp()+interval '1 day' END WHERE serial_number=$1`, storeSerial, assigned)
	}
	reasons := func(want string) {
		t.Helper()
		devices, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, Asset{AdamID: storeAdam, PricingParam: storePricing}, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		installs, err := f.service.ReadDeviceInstalls(f.ctx, f.session, f.mac)
		if err != nil {
			t.Fatal(err)
		}
		if len(devices.Devices) != 1 || devices.Devices[0].Install == nil || len(installs.Installs) != 1 {
			t.Fatalf("devices %+v, installs %+v", devices.Devices, installs.Installs)
		}
		for name, got := range map[string]*string{"assignment": devices.Devices[0].Install.ModeChangeReason, "device": installs.Installs[0].ModeChangeReason} {
			if got == nil && want != "" || got != nil && *got != want {
				t.Fatalf("%s read reason = %v, want %q", name, got, want)
			}
		}
	}
	licence(false)
	f.edit(t, "optional")
	f.pass(t)
	if identifier, mode, _ := f.managedDeclaration(t); identifier != published || mode != "Required" {
		t.Fatalf("%s is %s, want it left Required", identifier, mode)
	}
	reasons("delivery-unavailable")

	// Taking the change back ends the explanation.
	f.edit(t, "required")
	f.pass(t)
	reasons("")

	f.edit(t, "optional")
	f.pass(t)
	reasons("delivery-unavailable")
	licence(true)
	f.pass(t)
	if _, mode, _ := f.managedDeclaration(t); mode != "Optional" {
		t.Fatalf("mode %s, want Optional once the licence is held", mode)
	}
	reasons("")
}
