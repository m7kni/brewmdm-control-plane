package pkgcatalogue_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// sharedShort gives the item builds 200 and 201 of short version 2.1, with 201
// approved for new installs.
func (f *deliveryFixture) sharedShort(t *testing.T) pkgcatalogue.Revision {
	t.Helper()
	f.byBuild(t)
	newer := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion, p.BundleVersion = "2.1", "201" })
	f.promote(t, newer)
	return newer
}

// lists has the Mac answer a new inventory query with the shared short version.
func (f deliveryFixture) lists(t *testing.T, mac uuid.UUID) {
	t.Helper()
	if f.openQueries(t, mac) == 0 {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
	}
	f.answerStandingInventory(t, mac, apps(listedShort("2.1")))
}

// reports requires what the patch report says about the only Mac.
func (f deliveryFixture) reports(t *testing.T, want string) {
	t.Helper()
	evidence := titlePatchEvidence(t, f, f.h.ApplicationPool(), time.Now().UTC())
	if len(evidence) != 1 || len(evidence[0].Targets) != 1 {
		t.Fatalf("evidence = %+v, want one Mac", evidence)
	}
	if got := evidence[0].Targets[0].InstalledVersion; got == nil || *got != want {
		t.Errorf("the patch report names %v, want %q", got, want)
	}
}

// A short version that two builds share proves neither. The Mac gets the wanted
// build once, and the result of that delivery settles which one it has.
func TestSharedShortVersionIsSettledByOneDelivery(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{pkgcatalogue.ModeRequired, pkgcatalogue.ModeUpdateOnly} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f, _ := newHostedFixture(t)
			newer := f.sharedShort(t)
			mac := f.mac(t, 8191)
			if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: mac.String(),
				VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: newer.ID, Mode: mode}); err != nil {
				t.Fatal(err)
			}
			f.reconcile(t)
			f.lists(t, mac)
			if got := f.target(t, mac); got.State != pkgcatalogue.StateUpdatePending {
				t.Fatalf("a Mac that may have the older build = %s, want %s", got.State, pkgcatalogue.StateUpdatePending)
			}
			f.reports(t, "2.1 (build not reported)")
			if result := f.reconcile(t); result.Queued != 1 {
				t.Fatalf("the wanted build was not queued: %+v", result)
			}
			install, _ := f.sent(t, mac)
			f.answer(t, mac, install, nil)
			// The delivery's own check, then what an administrator asks later.
			for range 3 {
				f.lists(t, mac)
				if got := f.target(t, mac); got.State != pkgcatalogue.StateVerified {
					t.Fatalf("after the delivery = %s, want %s", got.State, pkgcatalogue.StateVerified)
				}
				f.reports(t, "201")
				f.reconcile(t)
				if n := f.deliveries(t, mac); n != 1 {
					t.Fatalf("%d packages sent, want 1", n)
				}
			}
			// The device signs in to a new enrolment: what it had before proves nothing.
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, mac)
			f.lists(t, mac)
			if got := f.target(t, mac); got.State != pkgcatalogue.StateUpdatePending {
				t.Errorf("after a new enrolment = %s, want %s", got.State, pkgcatalogue.StateUpdatePending)
			}
		})
	}
}

// A package that the Mac refused proves nothing about the build it lists.
func TestRefusedPackageDoesNotProveASharedShortVersion(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	newer := f.sharedShort(t)
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, newer.ID)
	f.reconcile(t)
	f.lists(t, mac)
	f.reconcile(t)
	f.failInstall(t, mac)
	f.lists(t, mac)
	if got := f.target(t, mac); got.State != pkgcatalogue.StateRetryPending {
		t.Errorf("after the Mac refused the package = %s, want %s", got.State, pkgcatalogue.StateRetryPending)
	}
	f.reports(t, "2.1 (build not reported)")
}

// The older of two builds is not sent to a Mac that may have the newer one.
func TestSharedShortVersionIsNeverDowngraded(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.sharedShort(t)
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.lists(t, mac)
	if got := f.target(t, mac); got.State != pkgcatalogue.StateIncomparable {
		t.Errorf("a Mac that may have the newer build = %s, want %s", got.State, pkgcatalogue.StateIncomparable)
	}
	f.reconcile(t)
	if n := f.deliveries(t, mac); n != 0 {
		t.Fatalf("%d packages sent, want none", n)
	}
}

// A Mac that took the older build from this server is updated when the newer one is
// wanted.
func TestMacThatTookTheOlderBuildOfASharedShortVersionIsUpdated(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.byBuild(t)
	f.promote(t, f.first)
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFollowApproved, "")
	f.reconcile(t)
	f.answerStandingInventory(t, mac, apps())
	f.reconcile(t)
	install, _ := f.sent(t, mac)
	f.answer(t, mac, install, nil)
	f.lists(t, mac)
	newer := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion, p.BundleVersion = "2.1", "201" })
	if got := f.target(t, mac); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("before the newer build is wanted = %s, want %s", got.State, pkgcatalogue.StateVerified)
	}
	f.reports(t, "200")
	f.promote(t, newer)
	if got := f.target(t, mac); got.State != pkgcatalogue.StateUpdatePending {
		t.Errorf("once the newer build is wanted = %s, want %s", got.State, pkgcatalogue.StateUpdatePending)
	}
}
