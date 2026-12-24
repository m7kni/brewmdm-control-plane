package appsbooks

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// optionalFloorCase is one device with one assignment, ready for the planner.
type optionalFloorCase struct {
	f      catalogueStoreFixture
	device uuid.UUID
	target installTarget
	exec   func(string, ...any)
}

func newOptionalFloorCase(t *testing.T, mac bool, mode, osVersion string) optionalFloorCase {
	t.Helper()
	f := newCatalogueStoreFixture(t)
	const adam, pricing, bundle, serial = "123456", "STDQ", "app.example.fixture", "fixture-serial-1"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	var device uuid.UUID
	if mac {
		device = f.seedInstallMac(t, serial)
	} else {
		device = f.seedInstallDevice(t, serial)
	}
	f.enableDeclarativeInstall(t, device)
	if osVersion == "" {
		exec(`UPDATE mdm_devices SET os_version=NULL WHERE serial_number=$1`, serial)
	} else {
		exec(`UPDATE mdm_devices SET os_version=$2 WHERE serial_number=$1`, serial, osVersion)
	}
	group := f.seedGroup(t, "optional-floor-group")
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),$7)`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID, mode)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, serial}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Enrolment: device, Adam: adam, Pricing: pricing, Serial: serial, Bundle: bundle}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, device).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	return optionalFloorCase{f: f, device: device, target: target, exec: exec}
}

func (c optionalFloorCase) queue(t *testing.T) {
	t.Helper()
	if err := queueInstall(c.f.ctx, c.f.h.ApplicationPool(), c.f.uid, c.target); err != nil {
		t.Fatal(err)
	}
}

// outcome is the device-side state and reason, as the device detail page reads it.
func (c optionalFloorCase) outcome(t *testing.T) (string, string) {
	t.Helper()
	read, err := c.f.service.ReadDeviceInstalls(c.f.ctx, c.f.session, c.device)
	if err != nil || len(read.Installs) != 1 {
		t.Fatalf("device installs: %+v %v", read, err)
	}
	reason := ""
	if read.Installs[0].Reason != nil {
		reason = *read.Installs[0].Reason
	}
	return read.Installs[0].State, reason
}

func (c optionalFloorCase) published(t *testing.T) bool {
	t.Helper()
	var count int
	identifier := declarative.ManagedAppPrefix + c.target.ID.String()
	if err := c.f.h.MigrationPool().QueryRow(c.f.ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.identifier IN ($2::text,$2::text||'.activation')`, c.device, identifier).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count == 2
}

// heldBack is the assignment view's count of devices held back for their OS.
func (c optionalFloorCase) heldBack(t *testing.T) *OptionalHeldBack {
	t.Helper()
	read, err := c.f.service.ReadAssignmentDevices(c.f.ctx, c.f.session, c.f.uid, Asset{AdamID: c.target.Adam, PricingParam: c.target.Pricing}, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	return read.OptionalHeldBack
}

func TestOptionalOfferIsHeldBackBelowTheFloorAndPublishedOnceTheDeviceReachesIt(t *testing.T) {
	t.Parallel()
	floor := schema.OptionalAppsMinimumVersion()
	if floor != "17.2" {
		t.Fatalf("Apple's floor for Optional apps is 17.2, the generated catalogue says %q", floor)
	}
	wantReason := "optional-needs-os-" + floor
	c := newOptionalFloorCase(t, false, "optional", "17.1")

	c.queue(t)
	if state, reason := c.outcome(t); state != InstallBlocked || reason != wantReason || c.published(t) {
		t.Fatalf("below the floor: %s (%s), published %v", state, reason, c.published(t))
	}
	if held := c.heldBack(t); held == nil || held.Count != 1 || held.MinimumVersion != floor {
		t.Fatalf("assignment view count below the floor: %+v", held)
	}

	// The device reports a newer release: the next evaluation publishes with no
	// admin action, and the hold and its count are gone.
	c.exec(`UPDATE mdm_devices SET os_version='17.2' WHERE serial_number=$1`, c.target.Serial)
	c.queue(t)
	if state, reason := c.outcome(t); state != InstallDeclarationAssigned || reason != "" || !c.published(t) {
		t.Fatalf("at the floor: %s (%s), published %v", state, reason, c.published(t))
	}
	if held := c.heldBack(t); held != nil {
		t.Fatalf("assignment view count after the upgrade: %+v", held)
	}
}

func TestOptionalOfferAtTheFloorOrAboveIsPublished(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"17.2", "17.2.1", "18.0"} {
		t.Run(version, func(t *testing.T) {
			c := newOptionalFloorCase(t, false, "optional", version)
			c.queue(t)
			if state, reason := c.outcome(t); state != InstallDeclarationAssigned || reason != "" || !c.published(t) {
				t.Fatalf("%s: %s (%s), published %v", version, state, reason, c.published(t))
			}
		})
	}
}

func TestOptionalOfferPatchReleaseBelowTheFloorIsHeldBack(t *testing.T) {
	t.Parallel()
	c := newOptionalFloorCase(t, false, "optional", "17.1.2")
	c.queue(t)
	if state, reason := c.outcome(t); state != InstallBlocked || reason != "optional-needs-os-"+schema.OptionalAppsMinimumVersion() || c.published(t) {
		t.Fatalf("17.1.2: %s (%s), published %v", state, reason, c.published(t))
	}
}

// A device that has not reported its OS version is refused as it is for every
// other version-gated declaration: not published, with the generic target
// reason every unvalidated target gets, and
// not counted as held back for the floor.
func TestOptionalOfferWithUnknownOSVersionIsNotPublishedAndNotCountedAsHeld(t *testing.T) {
	t.Parallel()
	c := newOptionalFloorCase(t, false, "optional", "")
	c.queue(t)
	if state, reason := c.outcome(t); state != InstallBlocked || reason != "target-unsupported" || c.published(t) {
		t.Fatalf("unknown version: %s (%s), published %v", state, reason, c.published(t))
	}
	if held := c.heldBack(t); held != nil {
		t.Fatalf("unknown version counted as held back: %+v", held)
	}
	c.exec(`UPDATE mdm_devices SET os_version='18.0' WHERE serial_number=$1`, c.target.Serial)
	c.queue(t)
	if !c.published(t) {
		t.Fatal("the offer was not published once the version was known")
	}
}

func TestRequiredAssignmentIsNotHeldBackByTheOptionalFloor(t *testing.T) {
	t.Parallel()
	c := newOptionalFloorCase(t, false, "required", "17.1")
	c.queue(t)
	if _, reason := c.outcome(t); reason == "optional-needs-os-"+schema.OptionalAppsMinimumVersion() {
		t.Fatalf("a Required install was held back for the Optional floor")
	}
	if count, _ := c.f.queuedInstalls(t, c.device); count != 1 {
		t.Fatalf("a Required install below the floor goes by the command route, queued %d", count)
	}
	if held := c.heldBack(t); held != nil {
		t.Fatalf("Required counted as held back: %+v", held)
	}
}

func TestMacOptionalOfferIsNotJudgedByTheIOSFloor(t *testing.T) {
	t.Parallel()
	// macOS 15 is below the iOS number only by accident of numbering; the floor
	// applies to iOS and iPadOS targets alone.
	old := newOptionalFloorCase(t, true, "optional", "15.7")
	old.queue(t)
	if _, reason := old.outcome(t); reason == "optional-needs-os-"+schema.OptionalAppsMinimumVersion() {
		t.Fatal("a Mac was held back for the iOS floor")
	}
	current := newOptionalFloorCase(t, true, "optional", "26.0")
	current.queue(t)
	if state, reason := current.outcome(t); state != InstallDeclarationAssigned || reason != "" || !current.published(t) {
		t.Fatalf("Mac Optional offer: %s (%s), published %v", state, reason, current.published(t))
	}
}
