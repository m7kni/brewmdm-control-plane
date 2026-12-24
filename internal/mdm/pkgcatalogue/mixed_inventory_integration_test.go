package pkgcatalogue_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

const oldToolVersion = "1.2.2"

func mixedTool(short, build string) map[string]any {
	return map[string]any{"Identifier": "com.example.tool", "ShortVersion": short, "Version": build, "Installing": false}
}

// elapseVerification moves the fixture's delivery and earlier asks back together.
// Keep their queue update times recent to exercise the standing cooldown.
func (f deliveryFixture) elapseVerification(t *testing.T, e uuid.UUID) {
	t.Helper()
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET verified_at=verified_at-interval '90 seconds' WHERE enrolment_id=$1`, e)
	f.exec(t, `UPDATE mdm_enrolment_queue q SET sent_at=q.sent_at-interval '90 seconds' FROM mdm_commands c
 WHERE q.enrolment_id=$1 AND c.id=q.command_id AND c.request_type='InstalledApplicationList'`, e)
}

func TestStandingCatalogueWaitsForSettledInventoryAfterVerification(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	f.promote(t, f.first)
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, Mode: pkgcatalogue.ModeUpdateOnly,
	}); err != nil {
		t.Fatal(err)
	}
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	const old = oldToolVersion
	desired := f.first.TargetVersion
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(mixedTool(old, old)))
	tick()
	install, _ := f.sent(t, e)
	f.answer(t, e, install, nil)
	f.answerStandingInventory(t, e, apps(mixedTool(old, desired)))

	got := f.target(t, e)
	if got.LatestAttempt == nil || got.LatestAttempt.Outcome != "verified" ||
		got.Observation.Version == nil || *got.Observation.Version != old {
		t.Fatalf("fixture did not verify using the other field: %+v", got)
	}
	tick()
	if got := f.deliveries(t, e); got != 1 {
		t.Fatalf("the mixed verification list queued another install: got %d deliveries, want 1", got)
	}
	if got := f.openQueries(t, e); got != 0 {
		t.Fatalf("the sweep queued %d queries before the version fields could settle", got)
	}
	if got.State != pkgcatalogue.StateAwaitingInventory {
		t.Fatalf("assignment state after the mixed list = %s, want awaiting-inventory", got.State)
	}
	checkReport := func(state, version string) {
		t.Helper()
		evidence := titlePatchEvidence(t, f, f.h.ApplicationPool(), time.Now().UTC())
		if len(evidence) != 1 || len(evidence[0].Targets) != 1 {
			t.Fatalf("patch evidence = %+v, want one title with one Mac", evidence)
		}
		target := evidence[0].Targets[0]
		if target.InventoryState != state || target.InstalledVersion == nil || *target.InstalledVersion != version {
			t.Fatalf("patch evidence = %+v, want %s with reported version %s", target, state, version)
		}
	}
	checkReport("unknown", old)
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 0 {
		t.Fatalf("manual reconciliation during settling = %+v", result)
	}

	// Move the verification and its request back without ageing the queue's
	// cooldown. The follow-up must come from the sweep, without a daily poll.
	f.elapseVerification(t, e)
	tick()
	tick()
	if got := f.openQueries(t, e); got != 1 {
		t.Fatalf("open follow-up inventory queries = %d, want one from the sweep", got)
	}
	f.answerStandingInventory(t, e, apps(mixedTool(desired, desired)))
	tick()
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified || f.deliveries(t, e) != 1 {
		t.Fatalf("assignment after the settled list = %+v, want verified with one delivery", got)
	}
	checkReport("reported", desired)

	// After a good match, the Mac really replaces the app with an older copy.
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(mixedTool(old, old)))
	tick()
	if got := f.target(t, e); got.State != pkgcatalogue.StateQueued || got.LatestAttempt == nil || got.LatestAttempt.Reason != "retry" || f.deliveries(t, e) != 2 {
		t.Fatalf("assignment after the downgrade = %+v, want one retry queued", got)
	}
	install, _ = f.sent(t, e)
	f.answer(t, e, install, nil)
	f.answerStandingInventory(t, e, apps(mixedTool(desired, desired)))
	tick()
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified || f.deliveries(t, e) != 2 {
		t.Fatalf("assignment after updating the downgraded app = %+v, want verified after one retry", got)
	}
}

func TestPersistentOlderVersionUsesExistingAttemptLimit(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reported(t, e, apps(mixedTool(oldToolVersion, oldToolVersion)))
	mixed := func() map[string]any { return apps(mixedTool(oldToolVersion, f.first.TargetVersion)) }
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("initial reconcile queued %d deliveries, want one", result.Queued)
	}
	const attempts = 3
	for n := 1; n <= attempts; n++ {
		install, kind := f.next(t, e)
		if kind != "InstallEnterpriseApplication" {
			t.Fatalf("sent %s, want install attempt %d", kind, n)
		}
		f.answer(t, e, install, nil)
		f.answerInventory(t, e, mixed())
		if got := f.target(t, e); got.State != pkgcatalogue.StateAwaitingInventory || got.DesiredAttempts != n ||
			got.LatestAttempt == nil || got.LatestAttempt.Outcome != "verified" || got.Retryable {
			t.Fatalf("attempt %d after verification = %+v, want awaiting-inventory", n, got)
		}
		f.elapseVerification(t, e)
		if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 1 {
			t.Fatalf("attempt %d follow-up = %+v, want one inventory request", n, result)
		}
		f.answerInventory(t, e, mixed())
		if n < attempts {
			if got := f.target(t, e); got.State != pkgcatalogue.StateRetryPending {
				t.Fatalf("attempt %d after a later mixed list = %+v, want retry-pending", n, got)
			}
			if result := f.reconcile(t); result.Queued != 1 {
				t.Fatalf("later mixed list after attempt %d queued %d retries, want one", n, result.Queued)
			}
		}
	}
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 0 {
		t.Fatalf("reconciliation at the attempt limit = %+v, want no more requests", result)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateRetryExhausted || !got.Retryable || f.deliveries(t, e) != attempts {
		t.Fatalf("assignment after reaching the attempt limit = %+v, want retry-exhausted", got)
	}
}

func TestRequiredPackageAndPostinstallWaitForSettledInventory(t *testing.T) {
	t.Parallel()
	f := newPackageScripts(t)
	f.acknowledgedInstall(t)
	desired := f.first.TargetVersion
	f.inventoried(t, mixedTool(oldToolVersion, desired))
	checkRequired := func(state string, observed bool) {
		t.Helper()
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		required, _, err := f.service.RequiredSoftwareTx(f.ctx, tx, f.enrolment, time.Now().UTC(), 2)
		if err != nil || len(required) != 1 {
			t.Fatalf("required software = %+v, %v, want one item", required, err)
		}
		if got := required[0]; got.Status.State != state || got.Observed != observed {
			t.Fatalf("required software = %+v, want state %s, observed %t", got, state, observed)
		}
	}
	f.expect(t, pkgcatalogue.StateAwaitingInventory, 1)
	checkRequired(pkgcatalogue.StateAwaitingInventory, false)
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_script_steps WHERE item_id=$1`, f.item); n != 0 {
		t.Fatalf("the mixed list started %d scripts, want none", n)
	}
	f.elapseVerification(t, f.enrolment)
	f.sweepOnce(t)
	if n := f.openQueries(t, f.enrolment); n != 1 {
		t.Fatalf("required assignment asked for %d follow-up lists, want one", n)
	}
	f.inventoried(t, mixedTool(desired, desired))
	f.sweepOnce(t)
	checkRequired(pkgcatalogue.StatePostinstallPending, false)
	f.run(t, "post-install", 0)
	f.expect(t, pkgcatalogue.StateVerified, 1)
	checkRequired(pkgcatalogue.StateVerified, true)
}
