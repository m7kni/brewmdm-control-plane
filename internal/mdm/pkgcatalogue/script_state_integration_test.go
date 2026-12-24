package pkgcatalogue_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// The evaluation that first reads a script's result also decides what follows from
// it. The step it reads must count as ended for all of that decision, or the Mac is
// asked to run a root script again.
func TestScriptResultIsDecidedOnce(t *testing.T) {
	t.Parallel()
	exit := func(code uint64) func(*testing.T, packageScripts, string) {
		return func(t *testing.T, f packageScripts, stage string) { f.run(t, stage, code) }
	}
	silent := func(t *testing.T, f packageScripts, stage string) {
		f.entry(t, stage)
		f.lapse(t)
	}
	for name, test := range map[string]struct {
		stage, reason, state string
		answer               func(*testing.T, packageScripts, string)
		packages             int
	}{
		"post-install passed":   {"post-install", pkgcatalogue.StepPassed, pkgcatalogue.StateVerified, exit(0), 1},
		"post-install failed":   {"post-install", pkgcatalogue.StepFailed, pkgcatalogue.StatePostinstallFailed, exit(1), 1},
		"post-install, silence": {"post-install", pkgcatalogue.StepNoResult, pkgcatalogue.StatePostinstallFailed, silent, 1},
		"pre-install passed":    {"pre-install", pkgcatalogue.StepPassed, pkgcatalogue.StateQueued, exit(0), 1},
		"pre-install failed":    {"pre-install", pkgcatalogue.StepFailed, pkgcatalogue.StatePreinstallFailed, exit(1), 0},
		"pre-install, silence":  {"pre-install", pkgcatalogue.StepNoResult, pkgcatalogue.StatePreinstallFailed, silent, 0},
	} {
		for by, decide := range map[string]func(packageScripts, *testing.T){
			"console": func(f packageScripts, t *testing.T) { f.reconcile(t) },
			"sweep":   packageScripts.sweepOnce,
		} {
			t.Run(name+"/"+by, func(t *testing.T) {
				t.Parallel()
				f := newPackageScripts(t)
				if test.stage == "post-install" {
					f.acknowledgedInstall(t)
					f.inventoried(t, tool(f.first.TargetVersion))
				} else {
					f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
					f.reportRunner(t)
					assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
					f.reconcile(t)
					f.inventoried(t)
				}
				decide(f, t)
				test.answer(t, f, test.stage)
				decide(f, t)
				decide(f, t)
				if n := f.steps(t, test.stage); n != 1 {
					t.Fatalf("the Mac was asked for %d %s scripts, want 1", n, test.stage)
				}
				if n := f.ended(t, test.reason); n != 1 {
					t.Fatalf("%d steps ended as %s, want 1", n, test.reason)
				}
				if payload := f.collect(t); len(payload.Entries) != 0 {
					t.Fatalf("the Mac was given another script: %+v", payload.Entries)
				}
				if n := f.count(t, `SELECT count(DISTINCT entry_id) FROM script_work_entries`); n != 1 {
					t.Fatalf("the server signed %d scripts, want 1", n)
				}
				if got, n := f.status(t), f.deliveries(t, f.enrolment); got.State != test.state || n != test.packages {
					t.Fatalf("state = %s with %d packages sent, want %s with %d", got.State, n, test.state, test.packages)
				}
			})
		}
	}
}

// The apps that need this one read the same result, also before anything has
// evaluated the item and stored it.
func TestPrerequisiteReadsTheReportedScriptResult(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		answer func(*testing.T, packageScripts)
		held   bool
	}{
		"passed":  {func(t *testing.T, f packageScripts) { f.run(t, "post-install", 0) }, false},
		"failed":  {func(t *testing.T, f packageScripts) { f.run(t, "post-install", 1) }, true},
		"silence": {func(t *testing.T, f packageScripts) { f.entry(t, "post-install"); f.lapse(t) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.acknowledgedInstall(t)
			second := f.dependent(t)
			f.inventoried(t, tool(f.first.TargetVersion))
			f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
			test.answer(t, f)
			f.requireHeld(t, second, "before the result was stored", test.held)
		})
	}
}
