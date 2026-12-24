package pkgcatalogue_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// asked gives the Mac an inventory query and returns its answer for later. The answer
// describes the Mac as it was before whatever the test does in between.
func (f packageScripts) asked(t *testing.T) func(...map[string]any) {
	t.Helper()
	if f.openQueries(t, f.enrolment) == 0 {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, f.enrolment.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
	}
	if _, kind := f.next(t, f.enrolment); kind != "InstalledApplicationList" {
		t.Fatalf("the Mac was sent %s, want the inventory query", kind)
	}
	return func(entries ...map[string]any) {
		t.Helper()
		f.answerStandingInventory(t, f.enrolment, apps(entries...))
	}
}

// closeCheck ends the time that the delivery's own check has to find the package.
func (f packageScripts) closeCheck(t *testing.T) {
	t.Helper()
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET verification_deadline=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, f.enrolment)
}

// An app may update itself before any inventory sees the version that was sent. The
// Mac still took that package, so it owes the script and the apps that need it wait.
func TestPostinstallScriptIsOwedWhenTheAppIsFirstSeenNewer(t *testing.T) {
	t.Parallel()
	newer := tool("99.0")
	for name, early := range map[string]bool{"while the check runs": true, "after the check gave up": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.acknowledgedInstall(t)
			second := f.dependent(t)
			if early {
				f.inventoried(t, newer)
				f.requireHeld(t, second, "while the check runs", true)
			}
			f.closeCheck(t)
			f.inventoried(t, newer)
			f.requireHeld(t, second, "after the check gave up", true)
			f.sweepOnce(t)
			if got := f.status(t); got.State != pkgcatalogue.StatePostinstallPending {
				t.Fatalf("state = %s, want the script to run", got.State)
			}
			f.run(t, "post-install", 0)
			f.requireHeld(t, second, "after the script passed", false)
			f.sweepOnce(t)
			if got, n := f.status(t), f.steps(t, "post-install"); got.State != pkgcatalogue.StateNewerInstalled || n != 1 {
				t.Fatalf("state = %s after %d scripts, want %s after 1", got.State, n, pkgcatalogue.StateNewerInstalled)
			}
		})
	}
}

// A package that did not bring the version that inventory shows owes nothing: the Mac
// had a newer one before it took the package, or it never took the package.
func TestPackageThatDidNotArriveOwesNoScript(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		version string // "" for the version that was sent
		take    func(*testing.T, packageScripts)
	}{
		"never given, same version":  {"", nil},
		"never given, newer version": {"99.0", nil},
		"refused, newer version":     {"99.0", func(t *testing.T, f packageScripts) { f.failInstall(t, f.enrolment) }},
		"had the newer version": {"99.0", func(t *testing.T, f packageScripts) {
			install, _ := f.sent(t, f.enrolment)
			f.answered(t, f.enrolment, install, "Acknowledged")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
			f.reportRunner(t)
			assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
			f.reconcile(t)
			f.inventoried(t)
			second := f.dependent(t)
			// This query is ahead of the package, so its answer comes first.
			answer := f.asked(t)
			f.expect(t, pkgcatalogue.StateQueued, 1)
			shown := tool(f.first.TargetVersion)
			if test.version != "" {
				shown = tool(test.version)
			}
			answer(shown)
			f.requireHeld(t, second, "before the Mac was given the package", false)
			if test.take == nil {
				return
			}
			test.take(t, f)
			f.inventoried(t, shown)
			f.requireHeld(t, second, "after the package", false)
			f.closeCheck(t)
			f.inventoried(t, shown)
			f.requireHeld(t, second, "after the check gave up", false)
			f.sweepOnce(t)
			if got, n := f.status(t), f.steps(t, "post-install"); got.State != pkgcatalogue.StateNewerInstalled || n != 0 {
				t.Fatalf("state = %s after %d scripts, want %s after none", got.State, n, pkgcatalogue.StateNewerInstalled)
			}
		})
	}
}

// An ask follows the same rule for its own package.
func TestAskRunsItsScriptWhenTheAppIsFirstSeenNewer(t *testing.T) {
	t.Parallel()
	newer := tool("99.0")
	for name, had := range map[string]bool{"updated itself": false, "had the newer version": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
			f.reportRunner(t)
			second := f.dependent(t)
			answer := f.asked(t)
			if _, err := f.install(t, "fixture-first-seen-newer"); err != nil {
				t.Fatal(err)
			}
			if had {
				answer(newer)
			} else {
				answer()
			}
			command, _ := f.sent(t, f.enrolment)
			f.answered(t, f.enrolment, command, "Acknowledged")
			f.inventoried(t, newer)
			f.requireHeld(t, second, "while the check runs", !had)
			f.closeCheck(t)
			f.inventoried(t, newer)
			if had {
				// Nothing holds the second app back, so its own package goes in the same tick.
				f.asks(t, pkgcatalogue.MacRequestNotInstalled, 2)
				if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE bundle_identifier='com.example.helper'`); n != 1 {
					t.Fatalf("%d packages of the second app sent, want 1", n)
				}
				if n := f.steps(t, "post-install"); n != 0 {
					t.Fatalf("%d post-install scripts started, want none", n)
				}
				return
			}
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.run(t, "post-install", 0)
			f.requireHeld(t, second, "after the script passed", false)
		})
	}
}
