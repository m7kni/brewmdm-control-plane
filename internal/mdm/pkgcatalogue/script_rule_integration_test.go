package pkgcatalogue_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// inventoried has the Mac answer an inventory query with a receipt, the evidence
// that the background sweep and the prerequisites read.
func (f packageScripts) inventoried(t *testing.T, entries ...map[string]any) {
	t.Helper()
	if f.openQueries(t, f.enrolment) == 0 {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, f.enrolment.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
	}
	f.answerStandingInventory(t, f.enrolment, apps(entries...))
}

// ended counts the closed steps with this reason, once no step is open.
func (f packageScripts) ended(t *testing.T, reason string) int {
	t.Helper()
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE closed_at IS NULL`); n != 0 {
		t.Fatalf("%d steps are still open", n)
	}
	return f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE closed_reason=$1`, reason)
}

func (f packageScripts) requireHeld(t *testing.T, second deliveryFixture, when string, want bool) {
	t.Helper()
	got := second.target(t, f.enrolment)
	if held := got.Prerequisite != nil && got.Prerequisite.Reason == pkgcatalogue.PrerequisiteAppScriptUnfinished; held != want || (!want && got.State != pkgcatalogue.StateInstallPending) {
		t.Fatalf("the dependent item %s = %+v, prerequisite %+v; want it held: %t", when, got, got.Prerequisite, want)
	}
}

// acknowledgedInstall assigns the item with a post-install script and has the Mac
// accept its package.
func (f packageScripts) acknowledgedInstall(t *testing.T) {
	t.Helper()
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.inventoried(t)
	f.expect(t, pkgcatalogue.StateQueued, 1)
	install, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, install, "Acknowledged")
}

// The delivery's own check gives up after two hours. An app that shows later is
// still that package, so its script is owed and the apps that need it wait.
func TestPrerequisiteWaitsForTheScriptOfALatePackage(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.acknowledgedInstall(t)
	second := f.dependent(t)
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET verification_deadline=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, f.enrolment)
	f.inventoried(t)
	f.inventoried(t, tool(f.first.TargetVersion))
	if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1 AND verification_state='not-installed'`, f.enrolment); n != 1 {
		t.Fatalf("%d deliveries ran out of time, want 1", n)
	}
	f.requireHeld(t, second, "before the script was asked for", true)
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 1)
	f.expect(t, pkgcatalogue.StatePostinstallFailed, 1)
	f.requireHeld(t, second, "after the script failed", true)
	f.inventoried(t, tool(f.first.TargetVersion))
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 0)
	f.expect(t, pkgcatalogue.StateVerified, 1)
	f.requireHeld(t, second, "after the script passed", false)
}

// An app that updates itself still owes the script of the package that installed it.
// Otherwise the apps that need it would wait for a script that nothing runs.
func TestPostinstallScriptIsOwedAfterTheAppUpdatesItself(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.acknowledgedInstall(t)
	second := f.dependent(t)
	f.inventoried(t, tool(f.first.TargetVersion))
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 1)
	f.expect(t, pkgcatalogue.StatePostinstallFailed, 1)
	f.inventoried(t, tool("99.0"))
	f.requireHeld(t, second, "while the script is owed", true)
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 0)
	f.expect(t, pkgcatalogue.StateNewerInstalled, 1)
	f.requireHeld(t, second, "after the script passed", false)
}

// wants assigns another version in place of the first, in this mode, and has the Mac
// report that version without a package from the server.
func (f packageScripts) wants(t *testing.T, mode string) {
	t.Helper()
	next := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion = "2.0.0" })
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(f.status(t).AssignmentIDs[0])); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: f.enrolment.String(),
		VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: next.ID, Mode: mode}); err != nil {
		t.Fatal(err)
	}
	f.inventoried(t, tool(next.TargetVersion))
}

// A failed script of a package that a person asked for holds other apps back, because the
// person can ask again. They cannot once another route owns the app.
func TestPrerequisiteIsReleasedWhenNobodyCanAskAgain(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	f.arrived(t, f.first)
	second := f.dependent(t)
	f.sweepOnce(t)
	f.run(t, "post-install", 1)
	f.sweepOnce(t)
	f.inventoried(t, tool(f.first.TargetVersion))
	f.requireHeld(t, second, "after the script failed", true)
	f.seedManagedAppOwnership(t, f.enrolment, toolItem.TargetBundleIdentifier)
	f.requireHeld(t, second, "when another route owns the app", false)
}

// An app that reaches a newly assigned version by itself still gets that package once
// from an ordinary assignment. The package brings its script, so other apps wait.
func TestPrerequisiteWaitsForThePackageThatReplacesTheApp(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.acknowledgedInstall(t)
	second := f.dependent(t)
	f.inventoried(t, tool(f.first.TargetVersion))
	f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
	f.run(t, "post-install", 1)
	f.wants(t, pkgcatalogue.ModeRequired)
	f.requireHeld(t, second, "before the package was sent", true)
	f.expect(t, pkgcatalogue.StateQueued, 2)
}

// A script that nothing will run does not hold other apps back: the assignment now
// wants an older version, which is never sent over the app, the Mac reached the wanted
// version by itself and only gets updates, another route owns the app, or the item is
// retired.
func TestPrerequisiteIsReleasedWhenNothingRunsItsScript(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*testing.T, packageScripts){
		"an older version is assigned": func(t *testing.T, f packageScripts) {
			older := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion = "1.0.0" })
			if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(f.status(t).AssignmentIDs[0])); err != nil {
				t.Fatal(err)
			}
			assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, older.ID)
		},
		"the app updated itself to the wanted version": func(t *testing.T, f packageScripts) {
			f.wants(t, pkgcatalogue.ModeUpdateOnly)
		},
		"another route owns the app": func(t *testing.T, f packageScripts) {
			f.seedManagedAppOwnership(t, f.enrolment, toolItem.TargetBundleIdentifier)
		},
		"the item is retired": func(t *testing.T, f packageScripts) {
			if _, err := f.service.RetireItem(f.ctx, f.owner, f.item); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.acknowledgedInstall(t)
			second := f.dependent(t)
			f.inventoried(t, tool(f.first.TargetVersion))
			f.expect(t, pkgcatalogue.StatePostinstallPending, 1)
			f.run(t, "post-install", 1)
			f.expect(t, pkgcatalogue.StatePostinstallFailed, 1)
			f.requireHeld(t, second, "while the script is owed", true)
			change(t, f)
			f.requireHeld(t, second, "when nothing runs the script", false)
		})
	}
}

// The Mac is given a script only while the sweep would let it go on, also when the
// sweep has not come by yet. The sweep then ends the step.
func TestSignerAndSweepShareTheRuleForAScript(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*testing.T, packageScripts){
		"two assignments want different versions": func(t *testing.T, f packageScripts) {
			other := f.admitApproved(t, func(p *flatpkgtest.Package) { p.ShortVersion = "2.0.0" })
			assign(t, f.deliveryFixture, "group", f.group(t, f.enrolment), pkgcatalogue.PolicyFixed, other.ID)
		},
		"the app is there already": func(t *testing.T, f packageScripts) {
			f.inventoried(t, tool(f.first.TargetVersion))
		},
		"another route owns the app": func(t *testing.T, f packageScripts) {
			f.seedManagedAppOwnership(t, f.enrolment, toolItem.TargetBundleIdentifier)
		},
		"the Mac's agent is no longer the verified one": func(t *testing.T, f packageScripts) {
			f.exec(t, `UPDATE mdm_agent_device_correlations SET status='high',confidence='high' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, f.enrolment)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
			f.ready(t)
			f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
			change(t, f)
			if payload := f.collect(t); len(payload.Entries) != 0 {
				t.Fatalf("the Mac was given %+v", payload.Entries)
			}
			f.sweepOnce(t)
			if n := f.ended(t, pkgcatalogue.StepSuperseded); n != 1 {
				t.Fatalf("%d steps ended as superseded, want 1", n)
			}
		})
	}
}

// An assignment that ends closes its script. A script that the Mac already has may
// still answer, so that step ends with its result or when the time for one is over.
func TestWithdrawnAssignmentClosesItsScript(t *testing.T) {
	t.Parallel()
	for name, collected := range map[string]bool{"not collected": false, "collected": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
			f.reportRunner(t)
			assignment := assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
			f.reconcile(t)
			f.observe(t)
			f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
			if collected {
				f.entry(t, "pre-install")
			}
			if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
				t.Fatal(err)
			}
			f.sweepOnce(t)
			want := pkgcatalogue.StepSuperseded
			if collected {
				if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE closed_at IS NULL`); n != 1 {
					t.Fatalf("%d steps are open while the Mac may still answer, want 1", n)
				}
				f.lapse(t)
				f.sweepOnce(t)
				want = pkgcatalogue.StepNoResult
			}
			if n := f.ended(t, want); n != 1 {
				t.Fatalf("%d steps ended as %s, want 1", n, want)
			}
		})
	}
}

func (f packageScripts) attachUninstall(t *testing.T, pre *scriptChoice) {
	t.Helper()
	raw, err := json.Marshal(map[string]*scriptChoice{"preInstall": pre, "postInstall": nil, "uninstall": {f.script(t, "Remove the app", "root"), 1}})
	if err != nil {
		t.Fatal(err)
	}
	f.call(http.MethodPost, "/scripts", string(raw), http.StatusOK, nil)
	f.reportRunner(t)
}

func (f packageScripts) uninstall(t *testing.T, status int) {
	t.Helper()
	f.call(http.MethodPost, "/uninstall", `{"enrolmentId":"`+f.enrolment.String()+`"}`, status, nil)
}

// An assignment made after the ask wants the app back. The Mac is not given the
// uninstall script then, also when the sweep has not come by yet.
func TestUninstallIsNotGivenToAMacAssignedSince(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attachUninstall(t, nil)
	f.observe(t, tool(f.first.TargetVersion))
	f.uninstall(t, http.StatusAccepted)
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	if payload := f.collect(t); len(payload.Entries) != 0 {
		t.Fatalf("the Mac was given %+v", payload.Entries)
	}
	f.asks(t, pkgcatalogue.MacRequestChanged, 0)
	if n := f.ended(t, pkgcatalogue.StepSuperseded); n != 1 {
		t.Fatalf("%d steps ended as superseded, want 1", n)
	}
}

// moveAgent pairs the Mac's agent with another enrolment.
func (f packageScripts) moveAgent(t *testing.T, other uuid.UUID) {
	t.Helper()
	f.exec(t, `UPDATE mdm_agent_device_correlations SET device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$2)
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, f.enrolment, other)
}

// Root work must not reach a Mac that the ask no longer suits. The signer checks that
// itself, before the sweep ends the ask.
func TestAskIsNotGivenToAMacItNoLongerSuits(t *testing.T) {
	t.Parallel()
	oneOff := func(t *testing.T, f packageScripts, _ uuid.UUID) {
		if _, err := f.install(t, "fixture-no-longer-suits"); err != nil {
			t.Fatal(err)
		}
	}
	selfService := func(t *testing.T, f packageScripts, other uuid.UUID) {
		left := 10
		if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
			t.Fatal(err)
		}
		f.submit(t, f.token, f.offer(t, f.groupOf(t, f.enrolment, other), pkgcatalogue.ApprovalNotRequired), "no-longer-suits")
	}
	uninstall := func(t *testing.T, f packageScripts, _ uuid.UUID) {
		f.observe(t, tool(f.first.TargetVersion))
		f.uninstall(t, http.StatusAccepted)
	}
	owned := func(t *testing.T, f packageScripts, _ uuid.UUID) {
		f.seedManagedAppOwnership(t, f.enrolment, toolItem.TargetBundleIdentifier)
	}
	// The offer covers the other enrolment too, so only the enrolment tells them apart.
	moved := func(t *testing.T, f packageScripts, other uuid.UUID) { f.moveAgent(t, other) }
	for _, test := range []struct {
		name        string
		ask, change func(*testing.T, packageScripts, uuid.UUID)
	}{
		{"one-off, another route owns the app", oneOff, owned},
		{"self-service, another route owns the app", selfService, owned},
		{"uninstall, another route owns the app", uninstall, owned},
		{"one-off, the agent belongs to another enrolment", oneOff, moved},
		{"self-service, the agent belongs to another enrolment", selfService, moved},
		{"uninstall, the agent belongs to another enrolment", uninstall, moved},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attachUninstall(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1})
			f.observe(t)
			other := f.mac(t, 8191)
			test.ask(t, f, other)
			if n := f.steps(t, "pre-install") + f.steps(t, "uninstall"); n != 1 {
				t.Fatalf("the ask started %d scripts, want 1", n)
			}
			test.change(t, f, other)
			if payload := f.collect(t); len(payload.Entries) != 0 {
				t.Fatalf("the Mac was given %+v", payload.Entries)
			}
			f.asks(t, pkgcatalogue.MacRequestChanged, 0)
			if n := f.ended(t, pkgcatalogue.StepSuperseded); n != 1 {
				t.Fatalf("%d steps ended as superseded, want 1", n)
			}
		})
	}
}

// A pass from an agent that has moved says nothing about the Mac that would get the package.
func TestAskSendsNoPackageAfterItsAgentMoved(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.reportRunner(t)
	if _, err := f.install(t, "fixture-moved-after-the-pass"); err != nil {
		t.Fatal(err)
	}
	f.run(t, "pre-install", 0)
	f.moveAgent(t, f.mac(t, 8191))
	f.asks(t, pkgcatalogue.MacRequestChanged, 0)
}

// Nor can a moved agent run the script that follows a package.
func TestAskEndsWhenItsAgentMovedBeforeTheSecondScript(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	if _, err := f.install(t, "fixture-moved-after-the-package"); err != nil {
		t.Fatal(err)
	}
	command, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.inventoried(t, tool(f.first.TargetVersion))
	f.moveAgent(t, f.mac(t, 8191))
	f.asks(t, pkgcatalogue.MacRequestChanged, 1)
	if n := f.steps(t, "post-install"); n != 0 {
		t.Fatalf("%d post-install scripts started, want none", n)
	}
}

// An agent that is paired with no enrolment may be paired with this one again, so the ask
// waits for it, as for any Mac that does not answer.
func TestAskWaitsForAnAgentThatLostItsPairing(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attachUninstall(t, nil)
	f.observe(t, tool(f.first.TargetVersion))
	f.uninstall(t, http.StatusAccepted)
	var agent uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT c.agent_device_id FROM mdm_agent_device_correlations c
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id WHERE e.id=$1`, f.enrolment).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none' WHERE agent_device_id=$1`, agent)
	f.asks(t, pkgcatalogue.MacRequestWaiting, 0)
	f.exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2,status='verified',confidence='verified'
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, f.enrolment, agent)
	f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 0)
}

// The script of a withdrawn assignment does not block what a person asks for next.
// One that the Mac already has goes first, until its time is over.
func TestAskFollowsTheScriptOfAWithdrawnAssignment(t *testing.T) {
	t.Parallel()
	for name, collected := range map[string]bool{"not collected": false, "collected": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attachUninstall(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1})
			assignment := assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
			f.reconcile(t)
			f.observe(t)
			f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
			if collected {
				f.entry(t, "pre-install")
			}
			if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
				t.Fatal(err)
			}
			if collected {
				f.uninstall(t, http.StatusConflict)
				f.lapse(t)
			}
			f.uninstall(t, http.StatusAccepted)
			f.entry(t, "uninstall")
		})
	}
}

// An app that is about to be removed does not satisfy an assignment that needs it.
func TestPrerequisiteWaitsWhileItsAppIsUninstalled(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attachUninstall(t, nil)
	f.inventoried(t, tool(f.first.TargetVersion))
	second := f.dependent(t)
	if got := second.target(t, f.enrolment); got.Prerequisite != nil {
		t.Fatalf("the dependent item waits for %+v before the uninstall", got.Prerequisite)
	}
	f.uninstall(t, http.StatusAccepted)
	if got := second.target(t, f.enrolment); got.Prerequisite == nil || got.Prerequisite.Reason != pkgcatalogue.PrerequisiteAppInventoryUnavailable {
		t.Fatalf("the dependent item = %+v, prerequisite %+v during the uninstall", got, got.Prerequisite)
	}
	f.run(t, "uninstall", 2)
	if ask := f.tick(t); ask.State != pkgcatalogue.MacRequestScriptFailed {
		t.Fatalf("uninstall = %+v", ask)
	}
	if got := second.target(t, f.enrolment); got.Prerequisite != nil {
		t.Fatalf("the dependent item waits for %+v after the uninstall ended", got.Prerequisite)
	}
}

// Inventory proves only what was so when the Mac was asked, not when it answered. A list
// without the app from before the uninstall script ended does not end the uninstall.
func TestEarlierQueryDoesNotProveAnUninstall(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attachUninstall(t, nil)
	f.observe(t, tool(f.first.TargetVersion))
	f.uninstall(t, http.StatusAccepted)
	answer := f.asked(t)
	f.run(t, "uninstall", 0)
	answer()
	f.asks(t, pkgcatalogue.MacRequestWaiting, 0)
	f.observe(t)
	f.asks(t, pkgcatalogue.MacRequestDone, 0)
}

// Nor does it let a failed script run again.
func TestEarlierQueryDoesNotStartAnotherTry(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.ready(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
	answer := f.asked(t)
	f.run(t, "pre-install", 1)
	answer()
	f.expect(t, pkgcatalogue.StatePreinstallFailed, 0)
	f.observe(t)
	f.expect(t, pkgcatalogue.StatePreinstallPending, 0)
}

// Nor does it show that a package reached the Mac, when the Mac already had that version.
func TestEarlierQueryDoesNotShowThatAPackageArrived(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	second := f.dependent(t)
	answer := f.asked(t)
	if _, err := f.install(t, "fixture-over-the-same-version"); err != nil {
		t.Fatal(err)
	}
	answer(tool(f.first.TargetVersion))
	f.requireHeld(t, second, "before the Mac took the package", false)
	command, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.inventoried(t, tool(f.first.TargetVersion))
	f.requireHeld(t, second, "after the package", true)
}

// The delivery's own check takes either version field, so the one that the item names is
// checked again, and only in inventory from after the Mac took the package.
func TestEarlierQueryDoesNotStartThePostinstallScript(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	answer := f.asked(t)
	if _, err := f.install(t, "fixture-other-version-field"); err != nil {
		t.Fatal(err)
	}
	answer(tool(f.first.TargetVersion))
	command, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, command, "Acknowledged")
	other := tool("0.9")
	other["Version"] = f.first.TargetVersion
	f.inventoried(t, other)
	f.asks(t, pkgcatalogue.MacRequestNotInstalled, 1)
	if n := f.steps(t, "post-install"); n != 0 {
		t.Fatalf("%d post-install scripts started, want none", n)
	}
}

// askedPackage has a person install the package on the Mac, up to its second script.
func (f packageScripts) askedPackage(t *testing.T, post uuid.UUID) {
	t.Helper()
	f.attach(t, nil, &scriptChoice{post, 1})
	f.reportRunner(t)
	if _, err := f.install(t, "fixture-asked-package"); err != nil {
		t.Fatal(err)
	}
	command, _ := f.sent(t, f.enrolment)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.inventoried(t, tool(f.first.TargetVersion))
}

// An ask reads a script's result once, as an assignment does. Nothing after that asks
// the Mac to run the script again.
func TestAskDecidesAScriptResultOnce(t *testing.T) {
	t.Parallel()
	pre := func(t *testing.T, f packageScripts) {
		f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
		f.reportRunner(t)
		if _, err := f.install(t, "fixture-decided-once"); err != nil {
			t.Fatal(err)
		}
	}
	post := func(t *testing.T, f packageScripts) { f.askedPackage(t, f.script(t, "Write the licence", "root")) }
	uninstall := func(t *testing.T, f packageScripts) {
		f.attachUninstall(t, nil)
		f.observe(t, tool(f.first.TargetVersion))
		f.uninstall(t, http.StatusAccepted)
	}
	for name, test := range map[string]struct {
		stage    string
		ask      func(*testing.T, packageScripts)
		packages int
		passed   string
		sent     int
	}{
		"pre-install":  {"pre-install", pre, 0, pkgcatalogue.MacRequestPackageSent, 1},
		"post-install": {"post-install", post, 1, pkgcatalogue.MacRequestDone, 1},
		"uninstall":    {"uninstall", uninstall, 0, pkgcatalogue.MacRequestWaiting, 0},
	} {
		for _, answer := range []string{pkgcatalogue.StepPassed, pkgcatalogue.StepFailed, pkgcatalogue.StepNoResult} {
			t.Run(name+"/"+answer, func(t *testing.T) {
				t.Parallel()
				f := newPackageScripts(t)
				test.ask(t, f)
				f.asks(t, pkgcatalogue.MacRequestWaitingForScript, test.packages)
				state, packages := pkgcatalogue.MacRequestScriptFailed, test.packages
				switch answer {
				case pkgcatalogue.StepPassed:
					f.run(t, test.stage, 0)
					state, packages = test.passed, test.sent
				case pkgcatalogue.StepFailed:
					f.run(t, test.stage, 1)
				default:
					f.entry(t, test.stage)
					f.lapse(t)
				}
				f.asks(t, state, packages)
				f.asks(t, state, packages)
				if n := f.steps(t, test.stage); n != 1 {
					t.Fatalf("the Mac was asked for %d scripts, want 1", n)
				}
				if n := f.ended(t, answer); n != 1 {
					t.Fatalf("%d steps ended as %s, want 1", n, answer)
				}
				if payload := f.collect(t); len(payload.Entries) != 0 {
					t.Fatalf("the Mac was given another script: %+v", payload.Entries)
				}
			})
		}
	}
}

// The package has had its second script once that passed. A revision made before the
// sweep comes by is for the next package.
func TestAskRunsNoLaterRevisionOfItsSecondScript(t *testing.T) {
	t.Parallel()
	for name, approved := range map[string]bool{"approved": true, "not approved": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			post := f.script(t, "Write the licence", "root")
			f.askedPackage(t, post)
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.run(t, "post-install", 0)
			f.revise(t, post, "", "root", 2)
			if approved {
				f.attach(t, nil, &scriptChoice{post, 2})
			}
			f.asks(t, pkgcatalogue.MacRequestDone, 1)
			if n := f.steps(t, "post-install"); n != 1 {
				t.Fatalf("the Mac was asked for %d post-install scripts, want 1", n)
			}
		})
	}
}

// The apps that need this one read an ask's result before the sweep has stored it.
func TestPrerequisiteReadsTheReportedResultOfAnAsk(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		exit uint64
		held bool
	}{"passed": {0, false}, "failed": {1, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			second := f.dependent(t)
			f.askedPackage(t, f.script(t, "Write the licence", "root"))
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.requireHeld(t, second, "before the script answered", true)
			f.run(t, "post-install", test.exit)
			f.requireHeld(t, second, "before the result was stored", test.held)
		})
	}
}

// A result that arrived before its Mac was retired is still what the script came to.
func TestAskOfARetiredMacKeepsTheResultThatArrived(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attachUninstall(t, nil)
	f.observe(t, tool(f.first.TargetVersion))
	f.uninstall(t, http.StatusAccepted)
	f.run(t, "uninstall", 0)
	f.exec(t, `WITH retirement AS (
 INSERT INTO mdm_enrolment_retirement_receipts(id, idempotency_digest, actor_user_id, request_fingerprint, target_enrolment_id,
 device_channel_id, retired_at, enrolment_count, identity_count, lineage_count, parked_command_count)
 SELECT gen_random_uuid(),sha256(uuid_send(id)),$2,sha256(uuid_send(id)),id,device_channel_id,clock_timestamp(),1,1,1,0
 FROM mdm_enrolments WHERE id=$1 RETURNING id,device_channel_id,retired_at)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at)
 SELECT device_channel_id,id,retired_at FROM retirement`, f.enrolment, f.owner.UserID)
	// Retirement marks the channel and checks the enrolment out in one transaction.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false, checked_out=true, token_update_tally=0,
 topic=NULL, push_magic=NULL, token_hex=NULL, updated_at=clock_timestamp() WHERE id=$1`, f.enrolment)
	f.asks(t, pkgcatalogue.MacRequestChanged, 0)
	if n := f.ended(t, pkgcatalogue.StepPassed); n != 1 {
		t.Fatalf("%d steps ended as passed, want 1", n)
	}
}
