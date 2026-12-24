package pkgcatalogue_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
)

// arrived has a person ask for the version and the Mac take it and show it.
func (f packageScripts) arrived(t *testing.T, revision pkgcatalogue.Revision) {
	t.Helper()
	if _, err := f.service.InstallOnMac(f.ctx, f.owner, f.enrolment, f.item, uuid.MustParse(revision.ID), "fixture-requested-package"); err != nil {
		t.Fatal(err)
	}
	command, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.inventoried(t, tool(revision.TargetVersion))
}

// owes requires the assignment's state, the post-install scripts started so far and
// what setup progress makes of them. The Mac was sent one package throughout.
func (f packageScripts) owes(t *testing.T, when, state string, scripts int, setup, reason string) pkgcatalogue.TargetStatus {
	t.Helper()
	got := f.status(t)
	if n, sent := f.steps(t, "post-install"), f.deliveries(t, f.enrolment); got.State != state || n != scripts || sent != 1 {
		t.Fatalf("%s: state = %s after %d scripts and %d packages, want %s after %d and 1", when, got.State, n, sent, state, scripts)
	}
	f.setUp(t, when, setup, reason)
	return got
}

func (f packageScripts) setUp(t *testing.T, when, state, reason string) {
	t.Helper()
	service, err := setupprogress.NewService(f.h.ApplicationPool(), f.service)
	if err != nil {
		t.Fatal(err)
	}
	_, tasks := setupFixture{f.deliveryFixture, service}.read(t, f.enrolment)
	if got := tasks[setupprogress.TaskSoftware]; got.State != state || got.Reason != reason {
		t.Fatalf("%s: setup progress = %s %s, want %s %s", when, got.State, got.Reason, state, reason)
	}
}

// One package on one Mac has one debt, whoever asked for it. The request runs the
// script while it is open. After that the assignment does, and until a pass it is not
// verified and the Mac is not set up.
func TestAssignmentTakesOverTheScriptOfARequestedPackage(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ version, settled string }{
		"the assigned version": {"", pkgcatalogue.StateVerified},
		"a newer version":      {"2.0.0", pkgcatalogue.StateNewerInstalled},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			requested := f.first
			if test.version != "" {
				requested = f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = test.version, test.version })
			}
			f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
			f.reportRunner(t)
			f.arrived(t, requested)
			assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
			f.owes(t, "before the script", pkgcatalogue.StateOtherDelivery, 0, setupprogress.StateWaiting, setupprogress.ReasonSoftwareOther)
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.reconcile(t)
			f.owes(t, "while the script waits", pkgcatalogue.StateOtherDelivery, 1, setupprogress.StateWaiting, setupprogress.ReasonSoftwareOther)

			f.run(t, "post-install", 1)
			f.asks(t, pkgcatalogue.MacRequestScriptFailed, 1)
			f.reconcile(t)
			f.owes(t, "after the script failed", pkgcatalogue.StatePostinstallFailed, 1, setupprogress.StateFailed, setupprogress.ReasonSoftwareScript)

			f.inventoried(t, tool(requested.TargetVersion))
			for range 2 {
				f.sweepOnce(t)
				f.reconcile(t)
				f.owes(t, "on the next try", pkgcatalogue.StatePostinstallPending, 2, setupprogress.StateWaiting, setupprogress.ReasonSoftwareScriptWaiting)
			}
			f.run(t, "post-install", 0)
			for range 2 {
				f.sweepOnce(t)
				f.reconcile(t)
				f.owes(t, "after the script passed", test.settled, 2, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved)
			}
		})
	}
}

// The request's failure is the first of the same number of tries that a package of an
// assignment has. A person then allows more, and each retry is one run.
func TestRequestedPackageHasOneBudgetForItsScript(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	f.arrived(t, f.first)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for range limits.AssignmentAttempts {
		f.sweepOnce(t)
		f.run(t, "post-install", 1)
		f.sweepOnce(t)
		f.inventoried(t, tool(f.first.TargetVersion))
	}
	f.sweepOnce(t)
	failed := step(t, f.owes(t, "after the last try", pkgcatalogue.StatePostinstallFailed, limits.AssignmentAttempts, setupprogress.StateFailed, setupprogress.ReasonSoftwareScript), "post-install")
	var out struct{ Reset bool }
	f.call(http.MethodPost, "/script-steps/"+failed.ID+"/retry", "{}", http.StatusOK, &out)
	if !failed.Retryable || !out.Reset {
		t.Fatalf("retry of %+v reset = %t", failed, out.Reset)
	}
	f.inventoried(t, tool(f.first.TargetVersion))
	f.sweepOnce(t)
	f.sweepOnce(t)
	f.owes(t, "after the retry", pkgcatalogue.StatePostinstallPending, limits.AssignmentAttempts+1, setupprogress.StateWaiting, setupprogress.ReasonSoftwareScriptWaiting)
}

// A request that ended before its script ran leaves the whole debt. One whose script
// passed leaves none.
func TestAssignmentRunsOnlyTheScriptThatARequestLeft(t *testing.T) {
	t.Parallel()
	t.Run("not run", func(t *testing.T) {
		t.Parallel()
		f := newPackageScripts(t)
		script := f.script(t, "Write the licence", "root")
		f.attach(t, nil, &scriptChoice{script, 1})
		f.reportRunner(t)
		f.arrived(t, f.first)
		assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
		f.revise(t, script, "", "root", 2)
		f.asks(t, pkgcatalogue.MacRequestChanged, 1)
		f.owes(t, "before the script is approved", pkgcatalogue.StateScriptApproval, 0, setupprogress.StateFailed, setupprogress.ReasonSoftwareScript)
		f.attach(t, nil, &scriptChoice{script, 2})
		f.sweepOnce(t)
		f.owes(t, "after the approval", pkgcatalogue.StatePostinstallPending, 1, setupprogress.StateWaiting, setupprogress.ReasonSoftwareScriptWaiting)
	})
	t.Run("passed", func(t *testing.T) {
		t.Parallel()
		f := newPackageScripts(t)
		f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
		f.reportRunner(t)
		f.arrived(t, f.first)
		assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
		f.sweepOnce(t)
		f.run(t, "post-install", 0)
		f.asks(t, pkgcatalogue.MacRequestDone, 1)
		f.reconcile(t)
		f.owes(t, "after the script passed", pkgcatalogue.StateVerified, 1, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved)
	})
}

// Without an assignment, setup progress reads the package that a person sent. It is
// not done either before its script has passed.
func TestSetupWaitsForTheScriptOfARequestedPackage(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		exit                 uint64
		ended, state, reason string
	}{
		"passed": {0, pkgcatalogue.MacRequestDone, setupprogress.StateDone, setupprogress.ReasonSoftwareObserved},
		"failed": {1, pkgcatalogue.MacRequestScriptFailed, setupprogress.StateFailed, setupprogress.ReasonSoftwareScript},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
			f.reportRunner(t)
			f.arrived(t, f.first)
			f.setUp(t, "before the script", setupprogress.StateWaiting, setupprogress.ReasonSoftwareScriptWaiting)
			f.sweepOnce(t)
			f.run(t, "post-install", test.exit)
			f.asks(t, test.ended, 1)
			f.setUp(t, "after the script "+name, test.state, test.reason)
		})
	}
}
