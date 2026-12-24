package pkgcatalogue_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// A Mac gives the short version in Version as well as in ShortVersion, so a
// package identified by its build is compared by its own short version.
func TestPackageIdentifiedByBuildIsConfirmedByShortVersion(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	item, _, err := f.service.CreateItem(f.ctx, f.owner, pkgcatalogue.ItemInput{DisplayName: "Build Tool", InstallerIdentifier: "com.example.build.pkg", PublisherTeamID: flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: "com.example.build", TargetVersionField: "CFBundleVersion"})
	if err != nil {
		t.Fatal(err)
	}
	f.item = uuid.MustParse(item.ID)
	revision := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Identifier, p.BundleID, p.ShortVersion, p.BundleVersion = "com.example.build.pkg", "com.example.build", "2.1", "200"
	})
	listed := func(version string) map[string]any {
		return apps(map[string]any{"Identifier": "com.example.build", "ShortVersion": version, "Version": version, "Installing": false})
	}
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, revision.ID)
	f.reconcile(t)
	f.answerInventory(t, mac, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	install, _ := f.next(t, mac)
	f.answer(t, mac, install, nil)
	verify, _ := f.next(t, mac)
	f.answer(t, mac, verify, listed("2.1"))
	if got := f.target(t, mac); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("after the Mac listed the package's short version = %+v; want verified", got)
	}
	// These later lists describe the app after the verified delivery has settled.
	f.elapseVerification(t, mac)
	for _, test := range []struct{ version, state string }{
		{"2.0", pkgcatalogue.StateUpdatePending},
		{"2.2", pkgcatalogue.StateIncomparable},
		// The build's own digits as a short version name something else.
		{"200", pkgcatalogue.StateIncomparable},
		{"2.1", pkgcatalogue.StateVerified},
	} {
		query, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList")
		if err != nil {
			t.Fatal(err)
		}
		f.answer(t, mac, query.CommandUUID, listed(test.version))
		if got := f.target(t, mac); got.State != test.state {
			t.Errorf("a Mac listing %s = %s, want %s", test.version, got.State, test.state)
		}
	}
}
