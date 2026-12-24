package pkgcatalogue_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func prerequisiteItem(t *testing.T, f deliveryFixture, name, bundle string) uuid.UUID {
	t.Helper()
	input := toolItem
	input.DisplayName, input.InstallerIdentifier, input.TargetBundleIdentifier = name, bundle+".pkg", bundle
	item, created, err := f.service.CreateItem(f.ctx, f.owner, input)
	if err != nil || !created {
		t.Fatalf("prerequisite item: created=%v, err=%v", created, err)
	}
	return uuid.MustParse(item.ID)
}

func TestCataloguePrerequisitesGateManualAndScheduledDelivery(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	mac := f.mac(t, 8191)
	helper := prerequisiteItem(t, f, "Example Helper", "com.example.helper")
	group := f.group(t, mac)
	// Both assignments name the same installer. The direct assignment must
	// not bypass the group's minimum OS, and vice versa for the required app.
	direct := pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: mac.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, PrerequisiteItemID: helper.String()}
	if assignment, created, err := f.service.SetAssignment(f.ctx, f.owner, f.item, direct); err != nil || !created || assignment.PrerequisiteItemID != helper.String() {
		t.Fatalf("record prerequisite: assignment=%+v created=%v err=%v", assignment, created, err)
	}
	if _, created, err := f.service.SetAssignment(f.ctx, f.owner, f.item, direct); err != nil || created {
		t.Fatalf("replay with same prerequisite: created=%v err=%v", created, err)
	}
	changed := direct
	changed.PrerequisiteItemID = ""
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, changed); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("replay dropping prerequisite: %v, want conflict", err)
	}
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "group", TargetID: group.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, MinimumOSVersion: "26.1",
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
	blocked := func(reason string) *pkgcatalogue.PrerequisiteWait {
		t.Helper()
		status := f.target(t, mac)
		if status.State != "waiting-for-prerequisite" || status.Prerequisite == nil || status.Prerequisite.Reason != reason || status.LatestAttempt != nil {
			t.Fatalf("status = %+v, prerequisite = %+v; want %s and no attempt", status, status.Prerequisite, reason)
		}
		if result := f.reconcile(t); result.Queued != 0 || len(result.Failures) != 0 {
			t.Fatalf("blocked manual reconciliation: %+v", result)
		}
		tick()
		if f.deliveries(t, mac) != 0 {
			t.Fatal("scheduler queued a delivery while a prerequisite was blocked")
		}
		return status.Prerequisite
	}
	if wait := blocked("os-below-minimum"); wait.MinimumOSVersion != "26.1" || wait.ObservedOSVersion != "26.0" || wait.ObservedAt == nil {
		t.Fatalf("OS refusal lacks evidence: %+v", wait)
	}
	// Show a scalar without a current witness does not satisfy the version requirement.
	f.exec(t, `UPDATE mdm_devices d SET os_version='26.1.0' FROM mdm_enrolments e WHERE e.id=$1 AND e.device_channel_id=d.device_channel_id`, mac)
	blocked("os-inventory-unavailable")
	updated, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, mac, updated.CommandUUID, map[string]any{"QueryResponses": map[string]any{"OSVersion": "26.1.0"}})
	blocked("app-inventory-unavailable")
	// The missing-evidence reconcile asks for one list through the existing inventory path.
	f.answerStandingInventory(t, mac, apps())
	if wait := blocked("app-not-installed"); wait.ItemID != helper.String() || wait.ObservedAt == nil {
		t.Fatalf("missing app status lacks evidence: %+v", wait)
	}
	refresh := func(entries ...map[string]any) {
		t.Helper()
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, mac, apps(entries...))
	}
	refresh(map[string]any{"Identifier": "com.example.helper", "Installing": true})
	blocked("app-inventory-unavailable")
	f.answerStandingInventory(t, mac, apps(map[string]any{"Identifier": "com.example.helper", "Installing": false}))
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, mac, limits.InventoryFreshness+time.Minute)
	// The stale observation must re-request inventory rather than admitting.
	blocked("app-inventory-unavailable")
	f.answerStandingInventory(t, mac, apps(map[string]any{"Identifier": "com.example.helper", "Installing": false}))
	if got := f.target(t, mac); got.State != pkgcatalogue.StateInstallPending || got.Prerequisite != nil {
		t.Fatalf("fresh settled prerequisite did not release the install: %+v", got)
	}
	tick()
	if got := f.target(t, mac); got.State != pkgcatalogue.StateQueued || got.LatestAttempt == nil || got.LatestAttempt.RevisionID != f.first.ID || f.deliveries(t, mac) != 1 {
		t.Fatalf("satisfied prerequisite did not queue the one approved revision: %+v", got)
	}
	_, manifest := f.sent(t, mac)
	_, body := f.fetched(t, manifest, f.first)
	if !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
		t.Fatal("the eligible Mac was not offered the exact approved package")
	}
	if result := f.reconcile(t); result.Queued != 0 {
		t.Fatalf("manual reconcile duplicated the scheduled install: %+v", result)
	}

	manual := f.mac(t, 8191)
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: manual.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, MinimumOSVersion: "26",
	}); err != nil {
		t.Fatal(err)
	}
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 1 {
		t.Fatalf("manual reconcile on a compatible Mac needs app inventory first: %+v", result)
	}
	f.answerInventory(t, manual, apps())
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, manual) != 1 {
		t.Fatalf("manual reconcile with satisfied OS floor should queue once: %+v", result)
	}
}

func TestCataloguePrerequisiteAdmissionRefusesMissingItemsAndCycles(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	mac := f.mac(t, 8191)
	helper := prerequisiteItem(t, f, "Example Helper", "com.example.helper")
	library := prerequisiteItem(t, f, "Example Library", "com.example.library")
	input := pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: mac.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved}
	set := func(item, required uuid.UUID, want error) pkgcatalogue.Assignment {
		t.Helper()
		input.PrerequisiteItemID = required.String()
		out, created, err := f.service.SetAssignment(f.ctx, f.owner, item, input)
		if !errors.Is(err, want) || created != (want == nil) {
			t.Fatalf("assignment depends on %s: created=%v err=%v, want %v", required, created, err, want)
		}
		return out
	}
	set(f.item, uuid.New(), pkgcatalogue.ErrNotFound)
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: mac.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, MinimumOSVersion: "26.latest",
	}); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("malformed minimum OS: %v, want invalid", err)
	}
	set(f.item, f.item, pkgcatalogue.ErrPrerequisiteCycle)
	first := set(f.item, helper, nil)
	set(helper, library, nil)
	set(library, f.item, pkgcatalogue.ErrPrerequisiteCycle)
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(first.ID)); err != nil {
		t.Fatal(err)
	}
	set(library, f.item, nil) // Historical edges do not block new intent.
}

func TestCataloguePrerequisiteConcurrentEdgesCannotCreateCycle(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	mac := f.mac(t, 8191)
	helper := prerequisiteItem(t, f, "Example Helper", "com.example.helper")
	errs := make(chan error, 2)
	start := make(chan struct{})
	for _, edge := range [][2]uuid.UUID{{f.item, helper}, {helper, f.item}} {
		go func() {
			<-start
			_, _, err := f.service.SetAssignment(f.ctx, f.owner, edge[0], pkgcatalogue.AssignmentInput{
				TargetKind: "enrolment", TargetID: mac.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, PrerequisiteItemID: edge[1].String(),
			})
			errs <- err
		}()
	}
	close(start)
	a, b := <-errs, <-errs
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, pkgcatalogue.ErrPrerequisiteCycle) {
		t.Fatalf("opposite prerequisite writes = %v and %v; want one accepted and one cycle refusal", a, b)
	}
}

// A package names its own macOS minimum. The package is not sent to an older
// Mac, whether or not the assignment asks for a minimum of its own.
func TestCataloguePackageMinimumGatesDelivery(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	mac := f.mac(t, 8191)
	f.setPackageMinimum(t, f.first.PackageSHA256, "26.1")
	// The lower assignment minimum is met, and does not replace the package's.
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: mac.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, MinimumOSVersion: "25",
	}); err != nil {
		t.Fatal(err)
	}
	f.reconcile(t)
	status := f.target(t, mac)
	if status.State != pkgcatalogue.StateWaitingPrerequisite || status.Prerequisite == nil || status.Prerequisite.Reason != pkgcatalogue.PrerequisiteOSBelowMinimum ||
		status.Prerequisite.MinimumOSVersion != "26.1" || status.Prerequisite.ObservedOSVersion != "26.0" {
		t.Fatalf("status = %+v, prerequisite = %+v; want the package's minimum", status, status.Prerequisite)
	}
	f.updatesTo(t, mac, "26.1")
	f.reconcile(t)
	f.answerInventory(t, mac, apps())
	f.reconcile(t)
	if n := f.deliveries(t, mac); n != 1 {
		t.Fatalf("deliveries to the updated Mac = %d, want 1; status %+v", n, f.target(t, mac))
	}
}
