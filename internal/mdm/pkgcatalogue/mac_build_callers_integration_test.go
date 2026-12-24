package pkgcatalogue_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// byBuild identifies the item by its build and gives it a first revision: short
// version 2.1, build 200.
func (f *deliveryFixture) byBuild(t *testing.T) {
	t.Helper()
	f.exec(t, `UPDATE mdm_package_catalogue_items SET target_version_field='CFBundleVersion' WHERE id=$1`, f.item)
	f.first = f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion, p.BundleVersion = "2.1", "200" })
}

// listedShort is an app list entry as macOS gives it, with no build.
func listedShort(version string) map[string]any {
	return map[string]any{"Identifier": "com.example.tool", "ShortVersion": version, "Version": version, "Installing": false}
}

// The patch report names the build of each Mac, with one read of the known builds
// for the title, however many Macs there are.
func TestTitlePatchEvidenceNamesTheBuildOfAShortVersion(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.byBuild(t)
	mac, _ := f.queuedInstall(t)
	install, _ := f.sent(t, mac)
	f.answer(t, mac, install, nil)
	f.answerStandingInventory(t, mac, apps(listedShort("2.1")))

	counter := &statementCounter{}
	config := f.h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	now := time.Now().UTC()
	statements := int64(0)
	for _, copies := range []int{0, 5} {
		if copies > 0 {
			f.copyMac(t, mac, copies)
		}
		counter.count.Store(0)
		evidence := titlePatchEvidence(t, f, pool, now)
		if len(evidence) != 1 || len(evidence[0].Targets) != copies+1 {
			t.Fatalf("evidence = %+v, want one title with %d Macs", evidence, copies+1)
		}
		for _, target := range evidence[0].Targets {
			if target.InventoryState != "reported" || target.InstalledVersion == nil || *target.InstalledVersion != "200" {
				t.Errorf("one of %d Macs = %+v, want build 200", copies+1, target)
			}
		}
		if got := counter.count.Load(); copies == 0 {
			statements = got
		} else if got != statements {
			t.Errorf("%d Macs took %d statements, one took %d", copies+1, got, statements)
		}
	}
}

// A late package of an item identified by its build has arrived when the Mac lists
// its short version, so an app that needs it waits for its script.
func TestPrerequisiteReadsTheBuildOfALatePackage(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.byBuild(t)
	f.acknowledgedInstall(t)
	second := f.dependent(t)
	f.closeCheck(t)
	f.inventoried(t)
	f.inventoried(t, listedShort("2.1"))
	f.requireHeld(t, second, "with the short version of the package", true)
}

// A Mac that had a newer build before it took the package owes no script, also
// when its list gave only the short version of that build.
func TestPackageOwesNoScriptWhenTheMacHadANewerBuild(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.byBuild(t)
	f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion, p.BundleVersion = "3.0", "300" })
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.inventoried(t)
	second := f.dependent(t)
	answer := f.asked(t) // ahead of the package, so its answer comes first
	f.expect(t, pkgcatalogue.StateQueued, 1)
	answer(listedShort("3.0"))
	install, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, install, "Acknowledged")
	f.inventoried(t, listedShort("3.0"))
	f.requireHeld(t, second, "after the package", false)
}
