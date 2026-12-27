package pkgcatalogue_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func (f packageScripts) sweepOnce(t *testing.T) {
	t.Helper()
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// tick runs the background sweep once and returns the item's newest ask.
func (f packageScripts) tick(t *testing.T) pkgcatalogue.MacRequest {
	t.Helper()
	f.sweepOnce(t)
	var out pkgcatalogue.MacRequests
	f.call(http.MethodGet, "/mac-requests", "", http.StatusOK, &out)
	if len(out.Items) == 0 {
		t.Fatal("the item lists no ask")
	}
	return out.Items[0]
}

// asks ticks and requires the newest ask's state and the packages sent so far.
func (f packageScripts) asks(t *testing.T, state string, deliveries int) pkgcatalogue.MacRequest {
	t.Helper()
	got := f.tick(t)
	if n := f.deliveries(t, f.enrolment); got.State != state || n != deliveries || (got.EndedAt == nil) != (state == pkgcatalogue.MacRequestWaitingForScript || state == pkgcatalogue.MacRequestPackageSent || state == pkgcatalogue.MacRequestWaiting) {
		t.Fatalf("ask = %+v with %d packages sent; want %s with %d", got, n, state, deliveries)
	}
	return got
}

func (f packageScripts) install(t *testing.T, key string) (appinstall.Delivery, error) {
	t.Helper()
	return f.service.InstallOnMac(f.ctx, f.owner, f.enrolment, f.item, uuid.MustParse(f.first.ID), key)
}

// A one-off install follows the order an assignment follows. Its package goes only
// after exit 0, under the id that the person was given.
func TestOneOffInstallRunsTheItemsScripts(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	pre, post := f.script(t, "Quit the app", "root"), f.script(t, "Write the licence", "root")
	f.attach(t, &scriptChoice{pre, 1}, &scriptChoice{post, 1})
	if _, err := f.install(t, "fixture-no-script-runner"); !errors.Is(err, pkgcatalogue.ErrScriptAgent) {
		t.Fatalf("an install on a Mac that cannot run scripts = %v", err)
	}
	f.reportRunner(t)
	held, err := f.install(t, "fixture-one-off-first")
	if err != nil || held.State != appinstall.StateWaitingForScript || held.CommandUUID != "" || held.ManifestURL != "" || f.deliveries(t, f.enrolment) != 0 {
		t.Fatalf("held install = %+v, %v", held, err)
	}
	if replay, err := f.install(t, "fixture-one-off-first"); err != nil || replay.ID != held.ID {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	if _, err := f.install(t, "fixture-one-off-again"); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("a second install beside the first = %v", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='managed-script.run-requested' AND subject_id=$1 AND actor_user_id=$2 AND data->>'itemId'=$3 AND data->>'enrolmentId'=$4`,
		pre, f.owner.UserID, f.item.String(), f.enrolment.String()); n != 1 {
		t.Fatalf("the ask left %d facts, want 1", n)
	}
	f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 0)
	f.run(t, "pre-install", 0)
	if got := f.asks(t, pkgcatalogue.MacRequestPackageSent, 1); got.ID != held.ID || f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE id=$1`, held.ID) != 1 {
		t.Fatalf("the package was not sent under the ask's id: %+v", got)
	}
	command, manifest := f.sent(t, f.enrolment)
	f.fetched(t, manifest, f.first)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.asks(t, pkgcatalogue.MacRequestPackageSent, 1)
	if n := f.steps(t, "post-install"); n != 0 {
		t.Fatalf("an acknowledgement started %d post-install scripts", n)
	}
	f.answerInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
	f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
	f.run(t, "post-install", 0)
	if got := f.asks(t, pkgcatalogue.MacRequestDone, 1); len(got.Scripts) != 2 || got.Scripts[0].State != pkgcatalogue.StepPassed || got.Scripts[1].State != pkgcatalogue.StepPassed {
		t.Fatalf("finished ask = %+v", got)
	}
}

func TestPostInstallWindowStartsAtPackageOutcome(t *testing.T) {
	for _, origin := range []string{"manual", "approved", "unattended"} {
		t.Run(origin, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, &scriptChoice{f.script(t, "Prepare", "root"), 1}, &scriptChoice{f.script(t, "Finish", "root"), 1})
			f.reportRunner(t)
			if origin == "manual" {
				if _, err := f.install(t, "post-install-window"); err != nil {
					t.Fatal(err)
				}
			} else {
				left := 10
				if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
					t.Fatal(err)
				}
				f.observe(t)
				approval := pkgcatalogue.ApprovalNotRequired
				if origin == "approved" {
					approval = pkgcatalogue.ApprovalRequired
				}
				request, _ := f.submit(t, f.token, f.offer(t, f.group(t, f.enrolment), approval), "post-install-window")
				if origin == "approved" {
					if _, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID)); err != nil {
						t.Fatal(err)
					}
				}
			}
			f.run(t, "pre-install", 0)
			ask := f.asks(t, pkgcatalogue.MacRequestPackageSent, 1)
			command, manifest := f.sent(t, f.enrolment)
			f.fetched(t, manifest, f.first)
			f.answered(t, f.enrolment, command, "Acknowledged")
			// The original ask is old, but the package has only just finished.
			f.exec(t, `UPDATE mdm_package_catalogue_mac_requests SET created_at=created_at-interval '9 days' WHERE id=$1`, ask.ID)
			f.answerInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1) // revisit the unissued step
			_, entry := f.entry(t, pkgcatalogue.StagePostInstall)
			// Work rechecks even a stored document. A newly queued script must
			// not extend the window once the package outcome itself is old.
			for _, expired := range []bool{false, true} {
				if expired {
					f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET verified_at=verified_at-interval '8 days' WHERE id=$1`, ask.ID)
				}
				doc, err := f.work.Work(f.ctx, f.token, nil)
				if err != nil || doc == nil {
					t.Fatalf("fetch stored document: %v", err)
				}
				n := f.count(t, `SELECT count(*) FROM script_work_entries e JOIN script_work_documents d ON d.id=e.document_id WHERE d.superseded_at IS NULL AND e.entry_id=$1`, entry.EntryID)
				if expired && n != 0 || !expired && n != 1 {
					t.Fatalf("expired=%t: current documents containing the post-install step = %d", expired, n)
				}
			}
		})
	}
}

// The package of a held install goes later, from the sweep. The person asked for that
// package now, so the audit log says so now and names the command it will go with.
func TestHeldInstallRecordsWhoAskedForThePackage(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.reportRunner(t)
	var held appinstall.Delivery
	for range 2 { // The second is a replay.
		var err error
		if held, err = f.install(t, "fixture-held-install-audit"); err != nil {
			t.Fatal(err)
		}
	}
	const asked = `SELECT count(*) FROM audit_events a JOIN mdm_package_catalogue_revisions r ON r.id=$5
 WHERE a.event_type='mdm.application.delivery-requested' AND a.subject_id=$1 AND a.actor_user_id=$2 AND a.data->>'sessionId'=$3 AND a.data->>'deliveryId'=$4
 AND a.data->>'expectedVersion'=r.target_version AND a.data->>'packageSha256'=encode(r.package_sha256,'hex')`
	if n := f.count(t, asked, f.enrolment, f.owner.UserID, f.owner.ID, held.ID, f.first.ID); n != 1 {
		t.Fatalf("the held install left %d facts about its package, want 1", n)
	}
	f.run(t, "pre-install", 0)
	f.asks(t, pkgcatalogue.MacRequestPackageSent, 1)
	if n := f.count(t, asked, f.enrolment, f.owner.UserID, f.owner.ID, held.ID, f.first.ID); n != 1 {
		t.Fatalf("%d facts name the person after the package went, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events a JOIN mdm_enterprise_application_deliveries d ON d.id::text=a.data->>'deliveryId' AND d.command_uuid=a.data->>'commandUuid'
 WHERE a.event_type='mdm.application.delivery-requested' AND d.id=$1`, held.ID); n != 2 {
		t.Fatalf("%d facts name the package's command, want the person's and the sweep's", n)
	}
}

// Nothing is sent after a failure or without a result, and asking again is the retry.
func TestOneOffInstallStopsWhenItsScriptDoesNotPass(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	script := f.script(t, "Quit the app", "root")
	f.attach(t, &scriptChoice{script, 1}, nil)
	f.reportRunner(t)
	ask := func(key string) {
		t.Helper()
		if _, err := f.install(t, key); err != nil {
			t.Fatal(err)
		}
	}
	ask("fixture-script-fails")
	f.run(t, "pre-install", 1)
	f.asks(t, pkgcatalogue.MacRequestScriptFailed, 0)

	ask("fixture-script-is-silent")
	f.entry(t, "pre-install")
	f.lapse(t)
	if got := f.asks(t, pkgcatalogue.MacRequestScriptFailed, 0); got.Scripts[0].State != pkgcatalogue.StepNoResult {
		t.Fatalf("a script with no result = %+v", got)
	}

	ask("fixture-script-answers-late")
	payload, entry := f.entry(t, "pre-install")
	f.lapse(t)
	f.report(t, payload, entry, 0)
	if got := f.asks(t, pkgcatalogue.MacRequestScriptFailed, 0); got.Scripts[0].State != pkgcatalogue.StepNoResult {
		t.Fatalf("a script with a late result = %+v", got)
	}

	ask("fixture-script-is-edited")
	f.revise(t, script, "", "root", 2)
	f.asks(t, pkgcatalogue.MacRequestChanged, 0)
	if _, err := f.install(t, "fixture-needs-approval"); !errors.Is(err, pkgcatalogue.ErrScriptApproval) {
		t.Fatalf("an install with an unapproved script = %v", err)
	}
}

// The package would arrive without its second script, so a change to that script while
// the first one runs stops the package too.
func TestOneOffInstallNeedsItsSecondScriptApprovedWhenItIsSent(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	post := f.script(t, "Write the licence", "root")
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, &scriptChoice{post, 1})
	f.reportRunner(t)
	if _, err := f.install(t, "fixture-second-script-is-edited"); err != nil {
		t.Fatal(err)
	}
	f.run(t, "pre-install", 0)
	f.revise(t, post, "", "root", 2)
	f.asks(t, pkgcatalogue.MacRequestChanged, 0)
}

// An app that a person asked for is ready for the apps that need it only once its
// post-install script has passed, as when an assignment installed it.
func TestPrerequisiteWaitsForTheScriptOfARequestedInstall(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, ended string
		exit        uint64
		waits       bool
	}{
		{"failed", pkgcatalogue.MacRequestScriptFailed, 1, true},
		{"passed", pkgcatalogue.MacRequestDone, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			f.attach(t, nil, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
			f.reportRunner(t)
			second := f.dependent(t)
			waits := func(when string, want bool) {
				t.Helper()
				got := second.target(t, f.enrolment)
				if held := got.Prerequisite != nil && got.Prerequisite.Reason == pkgcatalogue.PrerequisiteAppScriptUnfinished; held != want || held != (got.State == pkgcatalogue.StateWaitingPrerequisite) {
					t.Fatalf("the dependent item %s = %+v, prerequisite %+v; want it held: %t", when, got, got.Prerequisite, want)
				}
			}
			if _, err := f.install(t, "fixture-required-app"); err != nil {
				t.Fatal(err)
			}
			command, _ := f.sent(t, f.enrolment)
			f.answered(t, f.enrolment, command, "Acknowledged")
			f.answerStandingInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
			waits("before the script ran", true)
			f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
			f.run(t, "post-install", test.exit)
			if got := f.tick(t); got.State != test.ended {
				t.Fatalf("ask = %+v, want %s", got, test.ended)
			}
			waits("after the script "+test.name, test.waits)
			if !test.waits {
				return
			}
			// Without the script there is nothing left to wait for.
			f.attach(t, nil, nil)
			waits("without the script", false)
		})
	}
}

// An assignment starts nothing for the item while a person's ask is open there.
func TestAssignmentWaitsForAnOpenAsk(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, nil)
	f.reportRunner(t)
	if _, err := f.install(t, "fixture-ask-goes-first"); err != nil {
		t.Fatal(err)
	}
	assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.observe(t)
	f.expect(t, pkgcatalogue.StateOtherDelivery, 0)
	if n := f.steps(t, "pre-install"); n != 1 {
		t.Fatalf("the assignment started a second script: %d steps", n)
	}
}

// A self-service install runs the scripts too, and reads as confirmed only once the
// second one passes.
func TestSelfServiceInstallRunsTheItemsScripts(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	left := 10
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	f.observe(t)
	offer := f.offer(t, f.group(t, f.enrolment), pkgcatalogue.ApprovalNotRequired)
	expect := func(id, state, reason string, sent bool) {
		t.Helper()
		if got := f.requestState(t, id); got.State != state || reasonOf(got) != reason || (got.DeliveryID != nil) != sent {
			t.Fatalf("request = %+v, want %s %q with a package %t", got, state, reason, sent)
		}
	}
	first, _ := f.submit(t, f.token, offer, "script-fails")
	expect(first.ID, pkgcatalogue.RequestQueued, pkgcatalogue.ReasonAwaitingScript, false)
	f.run(t, "pre-install", 1)
	f.asks(t, pkgcatalogue.MacRequestScriptFailed, 0)
	expect(first.ID, pkgcatalogue.RequestFailed, pkgcatalogue.FailurePreinstall, false)

	second, created := f.submit(t, f.token, offer, "script-passes")
	if !created {
		t.Fatal("a failed request blocked the next one")
	}
	f.run(t, "pre-install", 0)
	if got := f.asks(t, pkgcatalogue.MacRequestPackageSent, 1); !got.SelfService {
		t.Fatalf("ask = %+v, want self-service", got)
	}
	expect(second.ID, pkgcatalogue.RequestQueued, "", true)
	command, manifest := f.sent(t, f.enrolment)
	f.fetched(t, manifest, f.first)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.answerInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
	f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
	expect(second.ID, pkgcatalogue.RequestAwaitingConfirmation, "", true)
	f.run(t, "post-install", 0)
	f.asks(t, pkgcatalogue.MacRequestDone, 1)
	expect(second.ID, pkgcatalogue.RequestConfirmed, "", true)
}

// A self-service ask lives from an offer to a group. A Mac that left the group is
// not given the first script, even before the sweep ends the ask. Once the package
// went, its second script still runs.
func TestSelfServiceScriptNeedsTheMacInTheOfferedGroup(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	left := 10
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	f.attach(t, &scriptChoice{f.script(t, "Quit the app", "root"), 1}, &scriptChoice{f.script(t, "Write the licence", "root"), 1})
	f.reportRunner(t)
	f.observe(t)
	group, other := f.group(t, f.enrolment), f.mac(t, 8191)
	f.submit(t, f.token, f.offer(t, group, pkgcatalogue.ApprovalNotRequired), "leaves-the-group")
	f.moveGroup(t, group, 2, other)
	if payload := f.collect(t); len(payload.Entries) != 0 {
		t.Fatalf("a Mac outside the offered group was given %+v", payload.Entries)
	}
	f.moveGroup(t, group, 3, f.enrolment)
	f.run(t, "pre-install", 0)
	f.asks(t, pkgcatalogue.MacRequestPackageSent, 1)
	command, manifest := f.sent(t, f.enrolment)
	f.fetched(t, manifest, f.first)
	f.answered(t, f.enrolment, command, "Acknowledged")
	f.answerInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
	f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
	f.moveGroup(t, group, 4, other)
	f.run(t, "post-install", 0)
	f.asks(t, pkgcatalogue.MacRequestDone, 1)
}

// An uninstall runs only because a person asked for it on that Mac. Exit 0 is not
// proof: it is done when inventory from after the script does not list the app.
func TestUninstallRunsOnlyWhenAskedAndIsProvedByInventory(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	body := `{"enrolmentId":"` + f.enrolment.String() + `"}`
	refused := func(want string) {
		t.Helper()
		var out struct{ Error string }
		f.call(http.MethodPost, "/uninstall", body, http.StatusConflict, &out)
		if out.Error != want {
			t.Fatalf("uninstall = %q, want %q", out.Error, want)
		}
	}
	ask := func() pkgcatalogue.MacRequest {
		t.Helper()
		var out pkgcatalogue.MacRequest
		f.call(http.MethodPost, "/uninstall", body, http.StatusAccepted, &out)
		if out.Kind != pkgcatalogue.MacUninstall || out.State != pkgcatalogue.MacRequestWaitingForScript || out.TargetVersion != f.first.TargetVersion {
			t.Fatalf("uninstall = %+v", out)
		}
		return out
	}
	refused("uninstall-script-missing")
	script := f.script(t, "Remove the app", "root")
	f.call(http.MethodPost, "/scripts", `{"preInstall":null,"postInstall":null,"uninstall":{"scriptId":"`+script.String()+`","revision":1}}`, http.StatusOK, nil)
	refused(pkgcatalogue.StateScriptAgent)
	f.reportRunner(t)
	installed := tool(f.first.TargetVersion)
	f.observe(t, installed)
	router, _ := f.cataloguePolicyRouter(t, f.enrolment)
	f.catalogueCall(t, router, session(f.ctx, t, f.h, "auditor").ID)(http.MethodPost, "/uninstall", body, http.StatusForbidden, nil)

	// Withdrawing the assignment leaves the app in place.
	assignment := assign(t, f.deliveryFixture, "enrolment", f.enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	refused("assigned")
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	f.sweepOnce(t)
	if n := f.steps(t, "uninstall"); n != 0 {
		t.Fatalf("a withdrawal started %d uninstalls", n)
	}

	first := ask()
	if again := ask(); again.ID != first.ID || f.steps(t, "uninstall") != 1 {
		t.Fatalf("asking again = %+v, want the open uninstall", again)
	}
	if _, err := f.install(t, "fixture-beside-uninstall"); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("an install beside an uninstall = %v", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='managed-script.run-requested' AND subject_id=$1 AND data->>'enrolmentId'=$2`, script, f.enrolment.String()); n != 1 {
		t.Fatalf("the ask left %d facts, want 1", n)
	}
	// The Mac is given this query before the script runs, so its answer proves nothing.
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, f.enrolment.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	early, _ := f.next(t, f.enrolment)
	f.run(t, "uninstall", 0)
	f.answer(t, f.enrolment, early, apps(installed))
	f.asks(t, pkgcatalogue.MacRequestWaiting, 0)
	f.observe(t, installed)
	f.asks(t, pkgcatalogue.MacRequestStillThere, 0)

	ask()
	f.run(t, "uninstall", 2)
	f.asks(t, pkgcatalogue.MacRequestScriptFailed, 0)

	ask()
	f.run(t, "uninstall", 0)
	f.asks(t, pkgcatalogue.MacRequestWaiting, 0)
	f.observe(t)
	f.asks(t, pkgcatalogue.MacRequestDone, 0)

	// The script's own run history and the Mac's page show the same runs.
	runs, err := managedscript.NewService(f.h.ApplicationPool()).Runs(f.ctx, f.owner, managedscript.RunFilter{ScriptID: script.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 3 {
		t.Fatalf("the script's history has %d runs, want 3", len(runs))
	}
	for _, run := range runs {
		if run.Trigger != managedscript.TriggerPackage {
			t.Fatalf("run = %+v, want a package run", run)
		}
	}
}

func TestPersonalPackageChecksEveryStep(t *testing.T) {
	for _, stage := range []string{"pre-install", "passed", "package", "post-install", "uninstall", "role", "scope"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			f := newPackageScripts(t)
			if stage == "uninstall" {
				f.attachUninstall(t, nil)
				f.observe(t, tool(f.first.TargetVersion))
				f.uninstall(t, http.StatusAccepted)
			} else {
				f.attach(t, &scriptChoice{f.script(t, "Before", "root"), 1}, &scriptChoice{f.script(t, "After", "root"), 1})
				f.reportRunner(t)
				if _, err := f.install(t, "fixture-personal-script"); err != nil {
					t.Fatal(err)
				}
				if stage == "passed" || stage == "package" || stage == "post-install" {
					f.run(t, "pre-install", 0)
				}
				if stage == "package" || stage == "post-install" {
					f.asks(t, pkgcatalogue.MacRequestPackageSent, 1)
					if stage == "post-install" {
						c, m := f.sent(t, f.enrolment)
						f.fetched(t, m, f.first)
						f.answered(t, f.enrolment, c, "Acknowledged")
						f.answerInventory(t, f.enrolment, apps(tool(f.first.TargetVersion)))
						f.asks(t, pkgcatalogue.MacRequestWaitingForScript, 1)
					}
				}
			}
			switch stage {
			case "scope":
				f.exec(t, `WITH setter AS (INSERT INTO users(state) VALUES('active') RETURNING id),
 owner AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM setter RETURNING user_id)
 UPDATE access_assignments SET role='operator',limited=true,set_by_user_id=owner.user_id,set_at=now() FROM owner WHERE access_assignments.user_id=$1`, f.owner.UserID)
			case "role":
				f.exec(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.owner.UserID)
			default:
				f.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, f.owner.UserID)
			}
			if stage == "package" {
				if n := f.count(t, `SELECT count(*) FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d USING(command_uuid) WHERE d.enrolment_id=$1 AND c.requested_by_user_id=$2 AND c.request_authority='operations.create'`, f.enrolment, f.owner.UserID); n != 1 {
					t.Fatalf("bound installs = %d", n)
				}
				reply, err := f.queue.ReportAndNext(f.ctx, f.enrolment, command.Result{Status: "Idle"})
				if err != nil || reply.Command != nil {
					t.Fatalf("offered a package after access ended: command=%t err=%v", reply.Command != nil, err)
				}
				if n := f.count(t, `SELECT count(*) FROM mdm_commands c JOIN mdm_enrolment_queue q ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.requested_by_user_id=$2 AND q.closed_reason='requester-ended'`, f.enrolment, f.owner.UserID); n != 1 {
					t.Fatalf("closed installs = %d", n)
				}
				return
			}
			if got := len(f.collect(t).Entries); got != 0 {
				t.Errorf("signed %d entries after access ended", got)
			}
			f.sweepOnce(t)
			if stage != "post-install" && f.deliveries(t, f.enrolment) != 0 {
				t.Fatal("queued package after requester lost access")
			}
		})
	}
}

func TestMacRequestsIncludeDeviceNameAndSerial(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	named := f.mac(t, 8191)
	namedToken, _ := f.silentMac(t, named)
	namedFix := f
	namedFix.enrolment = named
	namedFix.token = namedToken
	f.exec(t, `UPDATE mdm_devices SET serial_number='SYNTH-MAC-106' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, named)
	f.exec(t, `INSERT INTO device_logical_names(enrolment_id,logical_name,updated_by_user_id) VALUES($1,'Build Studio',$2)`, named, f.owner.UserID)
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, named.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, named, delivery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Studio Mac", "ModelName": "Mac Studio", "ProductName": "Mac14,13", "OSVersion": "26.0", "IsSupervised": true}})

	f.attachUninstall(t, nil)
	namedFix.reportRunner(t)
	f.observe(t, tool(f.first.TargetVersion))
	namedFix.observe(t, tool(f.first.TargetVersion))

	var asked pkgcatalogue.MacRequest
	f.call(http.MethodPost, "/uninstall", `{"enrolmentId":"`+named.String()+`"}`, http.StatusAccepted, &asked)
	if asked.DeviceNames == nil ||
		asked.DeviceName == nil || *asked.DeviceName != "Studio Mac" ||
		asked.LogicalName == nil || *asked.LogicalName != "Build Studio" ||
		asked.ModelName == nil || *asked.ModelName != "Mac Studio" ||
		asked.SerialNumber == nil || *asked.SerialNumber != "SYNTH-MAC-106" {
		t.Fatalf("uninstall response names = %+v", asked.DeviceNames)
	}
	f.uninstall(t, http.StatusAccepted)

	var listed pkgcatalogue.MacRequests
	f.call(http.MethodGet, "/mac-requests", "", http.StatusOK, &listed)
	if len(listed.Items) != 2 {
		t.Fatalf("mac-requests count = %d, want 2", len(listed.Items))
	}
	byEnrolment := map[string]pkgcatalogue.MacRequest{}
	for _, item := range listed.Items {
		byEnrolment[item.EnrolmentID] = item
	}
	gotNamed := byEnrolment[named.String()]
	if gotNamed.DeviceNames == nil ||
		gotNamed.DeviceName == nil || *gotNamed.DeviceName != "Studio Mac" ||
		gotNamed.LogicalName == nil || *gotNamed.LogicalName != "Build Studio" ||
		gotNamed.ModelName == nil || *gotNamed.ModelName != "Mac Studio" ||
		gotNamed.SerialNumber == nil || *gotNamed.SerialNumber != "SYNTH-MAC-106" {
		t.Fatalf("named mac-request = %+v", gotNamed.DeviceNames)
	}
	gotUnnamed := byEnrolment[f.enrolment.String()]
	if gotUnnamed.EnrolmentID != f.enrolment.String() ||
		gotUnnamed.DeviceName != nil ||
		gotUnnamed.LogicalName != nil ||
		gotUnnamed.SerialNumber != nil {
		t.Fatalf("unnamed mac-request = %+v", gotUnnamed)
	}
}
