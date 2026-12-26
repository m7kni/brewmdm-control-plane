package pkgcatalogue_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/micromdm/plist"
)

const packageOrigin = "https://packages.example.test"

type deliveryFixture struct {
	fixture
	item  uuid.UUID
	first pkgcatalogue.Revision
	queue *command.PostgresQueue
}

// newDeliveryFixture is a catalogue with delivery enabled against a synthetic
// origin and one approved revision (1.2.3) of the tool item.
func newDeliveryFixture(t *testing.T) deliveryFixture {
	t.Helper()
	f := deliveryFixture{fixture: newFixture(t, 0)}
	apps, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.EnableDelivery(apps, packageOrigin, inventory.NewService(f.h.ApplicationPool())); err != nil {
		t.Fatal(err)
	}
	f.queue = command.NewPostgresQueue(f.h.ApplicationPool())
	f.item = f.fixture.item(t)
	f.first = f.admitApproved(t, nil)
	return f
}

func (f deliveryFixture) admitApproved(t *testing.T, mutate func(*flatpkgtest.Package)) pkgcatalogue.Revision {
	t.Helper()
	raw := f.build(t, "trusted", mutate)
	revision, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(raw), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if revision, err = f.service.ApproveRevision(f.ctx, f.owner, f.item, uuid.MustParse(revision.ID), digest); err != nil {
		t.Fatal(err)
	}
	return revision
}

func (f deliveryFixture) promote(t *testing.T, revision pkgcatalogue.Revision) {
	t.Helper()
	var digest [32]byte
	copy(digest[:], mustHex(t, revision.PackageSHA256))
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, f.item, uuid.MustParse(revision.ID), digest); err != nil {
		t.Fatal(err)
	}
}

// mac seeds one supervised macOS device enrolment with every issued right
// and an authentication generation, observed through a real DeviceInformation
// answer as the enterprise delivery fixtures do.
func (f deliveryFixture) mac(t *testing.T, rights int64) uuid.UUID {
	t.Helper()
	e, channel := uuid.New(), "catalogue-mac-"+uuid.NewString()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{e, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, []any{e, rights}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, e, delivery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	return e
}

// next polls as the Mac and returns the next command's UUID and request type.
func (f deliveryFixture) next(t *testing.T, e uuid.UUID) (string, string) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command == nil {
		t.Fatalf("next command = %+v %v", reply, err)
	}
	return reply.Command.UUID, reply.Command.RequestType
}

// answer delivers commandUUID (polling first when it is not yet sent) and
// reports body as its Acknowledged answer.
func (f deliveryFixture) answer(t *testing.T, e uuid.UUID, commandUUID string, body map[string]any) {
	t.Helper()
	var state string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, commandUUID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state == "queued" {
		if sent, _ := f.next(t, e); sent != commandUUID {
			t.Fatalf("the Mac was sent %s before %s", sent, commandUUID)
		}
	}
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	full := map[string]any{"CommandUUID": commandUUID, "Status": "Acknowledged", "UDID": channel}
	for key, value := range body {
		full[key] = value
	}
	raw, err := plist.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

func apps(entries ...map[string]any) map[string]any {
	list := []any{map[string]any{"Identifier": "com.example.unrelated", "ShortVersion": "4.0", "Version": "40", "Installing": false}}
	for _, entry := range entries {
		list = append(list, entry)
	}
	return map[string]any{"InstalledApplicationList": list}
}

func tool(shortVersion string) map[string]any {
	return map[string]any{"Identifier": "com.example.tool", "ShortVersion": shortVersion, "Version": strings.ReplaceAll(shortVersion, ".", ""), "Installing": false}
}

// openInventoryQuery answers the one queued InstalledApplicationList query.
func (f deliveryFixture) answerInventory(t *testing.T, e uuid.UUID, body map[string]any) {
	t.Helper()
	var commandUUID string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state IN ('queued','in_flight') ORDER BY q.queue_position LIMIT 1`, e).Scan(&commandUUID); err != nil {
		t.Fatalf("no open inventory query: %v", err)
	}
	f.answer(t, e, commandUUID, body)
}

func (f deliveryFixture) target(t *testing.T, e uuid.UUID) pkgcatalogue.TargetStatus {
	t.Helper()
	status, err := f.service.ReadAssignmentStatus(f.ctx, f.auditor, f.item, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range status.Targets {
		if target.EnrolmentID == e.String() {
			return target
		}
	}
	t.Fatalf("enrolment %s not in status %+v", e, status)
	return pkgcatalogue.TargetStatus{}
}

func (f deliveryFixture) reconcile(t *testing.T) pkgcatalogue.ReconcileResult {
	t.Helper()
	result, err := f.service.Reconcile(f.ctx, f.owner, f.item, "")
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f deliveryFixture) deliveries(t *testing.T, e uuid.UUID) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, e)
}

func assign(t *testing.T, f deliveryFixture, kind string, target uuid.UUID, policy string, revision string) pkgcatalogue.Assignment {
	t.Helper()
	assignment, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: kind, TargetID: target.String(), VersionPolicy: policy, RevisionID: revision})
	if err != nil {
		t.Fatal(err)
	}
	return assignment
}

func TestOwnerReconcileWaitsForNewInventoryAfterClockCorrection(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	notFresh["clock moved back"](t, f, e)
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 1 || f.deliveries(t, e) != 0 {
		t.Fatalf("reconcile reused superseded absence: queued %d, inventory requested %d", result.Queued, result.InventoryRequested)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateAwaitingInventory || got.Observation.State != "unknown" {
		t.Fatalf("waiting for corrected inventory: %+v", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 0 {
		t.Fatalf("repeated reconcile duplicated pending work: %+v", result)
	}
	f.answerInventory(t, e, apps(tool("1.2.4")))
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 0 || f.deliveries(t, e) != 0 {
		t.Fatalf("newer version prompted another request or downgrade: %+v", result)
	}
	f.reported(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 1 {
		t.Fatalf("a fresh absence did not release the install: %+v", result)
	}
}

// AC4/AC5: a fixed assignment waits for fresh inventory, queues one install
// for a proven absence, never a second one while it is in progress (however
// many reconciliations run, concurrently or not), reports the Mac's
// acknowledgement as acknowledged rather than installed, and is verified only
// by the delivery's own correlated inventory answer.
func TestReconcileQueuesOneDeliveryAndKeepsAcknowledgementApartFromInstallation(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)

	if got := f.target(t, e); got.State != pkgcatalogue.StateAwaitingInventory || got.Desired == nil || got.Desired.RevisionID != f.first.ID || got.LatestAttempt != nil {
		t.Fatalf("before any inventory = %+v; want awaiting-inventory for the fixed revision", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 1 {
		t.Fatalf("first reconcile = queued %d inventory %d; want an inventory request and no delivery", result.Queued, result.InventoryRequested)
	}
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 0 {
		t.Fatalf("second reconcile = queued %d inventory %d; want nothing while the query is open", result.Queued, result.InventoryRequested)
	}
	f.answerInventory(t, e, apps())
	if got := f.target(t, e); got.State != pkgcatalogue.StateInstallPending || got.Observation.State != "absent" {
		t.Fatalf("after a fresh absence = %+v; want install-pending", got)
	}

	var wg sync.WaitGroup
	queued := make([]int, 6)
	failures := make([]error, 6)
	for index := range queued {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := f.service.Reconcile(f.ctx, f.owner, f.item, "")
			queued[index], failures[index] = result.Queued, err
		}()
	}
	wg.Wait()
	total := 0
	for index := range queued {
		if failures[index] != nil {
			t.Fatalf("concurrent reconcile %d: %v", index, failures[index])
		}
		total += queued[index]
	}
	if total != 1 || f.deliveries(t, e) != 1 {
		t.Fatalf("six concurrent reconciliations queued %d (deliveries %d); want exactly one", total, f.deliveries(t, e))
	}
	if result := f.reconcile(t); result.Queued != 0 || f.deliveries(t, e) != 1 {
		t.Fatalf("a replay queued again: %+v", result)
	}
	got := f.target(t, e)
	if got.State != pkgcatalogue.StateQueued || got.LatestAttempt == nil || got.LatestAttempt.Number != 1 || got.LatestAttempt.Reason != "install" || got.LatestAttempt.RevisionID != f.first.ID {
		t.Fatalf("after queueing = %+v", got)
	}
	var packageURL string
	var packageDigest []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT package_url, package_sha256 FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, e).Scan(&packageURL, &packageDigest); err != nil {
		t.Fatal(err)
	}
	if packageURL != packageOrigin+"/mdm/v1/package-catalogue/revisions/"+f.first.ID+"/package" || hexString(packageDigest) != f.first.PackageSHA256 {
		t.Fatalf("delivery package = %s %x; want the revision's own locator and digest", packageURL, packageDigest)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested' AND subject_id=$1 AND actor_user_id=$2`, e, f.owner.UserID); n != 1 {
		t.Fatalf("delivery audits = %d, want 1", n)
	}

	installUUID, requestType := f.next(t, e)
	if requestType != "InstallEnterpriseApplication" {
		t.Fatalf("the Mac was sent %s, want the install", requestType)
	}
	f.answer(t, e, installUUID, nil)
	got = f.target(t, e)
	if got.State != pkgcatalogue.StateAcknowledged || got.VerifiedBy != nil || got.LatestAttempt.Outcome != "in-progress" ||
		got.LatestAttempt.Delivery.Acknowledgement.State != "acknowledged" || got.LatestAttempt.Delivery.Verification.State != "checking" {
		t.Fatalf("after acknowledgement = %+v / %+v; want acknowledged, not verified", got, got.LatestAttempt)
	}
	if result := f.reconcile(t); result.Queued != 0 {
		t.Fatalf("reconcile queued beside an acknowledged attempt: %+v", result)
	}
	acknowledgedStatus, err := f.service.ReadAssignmentStatus(f.ctx, f.auditor, f.item, "")
	if err != nil {
		t.Fatal(err)
	}
	assertConsoleFixtureShape(t, acknowledgedStatus, "assignment-status.json")

	// The correlated verification answer reports the expected version.
	verifyUUID, requestType := f.next(t, e)
	if requestType != "InstalledApplicationList" {
		t.Fatalf("the Mac was sent %s, want the verification query", requestType)
	}
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	got = f.target(t, e)
	if got.State != pkgcatalogue.StateVerified || got.VerifiedBy == nil || *got.VerifiedBy != "delivery" || got.LatestAttempt.Outcome != "verified" {
		t.Fatalf("after verification = %+v", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || f.deliveries(t, e) != 1 {
		t.Fatalf("a verified assignment queued again: %+v", result)
	}
}

// AC4/AC5: an acknowledged install that is never verified ends not-verified,
// waits for a fresh observation made after it ended, then retries as attempt 2
// with the same revision, up to the published attempt bound.
func TestUnverifiedInstallRetriesOnlyAfterAFreshObservation(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps())
	// The verification window closes with the app still missing.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_deadline=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := appinstall.SweepVerificationDeadlines(f.ctx, f.h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	got := f.target(t, e)
	if got.State != pkgcatalogue.StateNotVerified || got.LatestAttempt.Outcome != "not-verified" || got.VerifiedBy != nil {
		t.Fatalf("after the window closed = %+v; want not-verified", got)
	}
	result := f.reconcile(t)
	if result.Queued != 0 || result.InventoryRequested != 1 {
		t.Fatalf("reconcile on an observation older than the outcome = %+v; want only an inventory request", result)
	}
	f.answerInventory(t, e, apps())
	if got := f.target(t, e); got.State != pkgcatalogue.StateRetryPending {
		t.Fatalf("after a fresh absence = %+v; want retry-pending", got)
	}
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 2 {
		t.Fatalf("retry not queued once: %+v", result)
	}
	got = f.target(t, e)
	if got.LatestAttempt.Number != 2 || got.LatestAttempt.Reason != "retry" || got.DesiredAttempts != 2 || got.State != pkgcatalogue.StateQueued {
		t.Fatalf("retry = %+v", got)
	}
}

// AC2/AC4: a follow-approved group assignment updates to a newly promoted
// revision only after the in-flight attempt for the earlier one ends, and the
// earlier delivery keeps its own revision's locator and digest.
func TestFollowApprovedGroupUpdatesAfterPromotionWithoutOverlap(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	f.promote(t, f.first)
	group := f.group(t, e)
	assign(t, f, "group", group, pkgcatalogue.PolicyFollowApproved, "")
	f.reconcile(t)
	f.answerInventory(t, e, apps(tool("1.2.2")))
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("update to the active revision not queued: %+v", result)
	}
	if got := f.target(t, e); got.LatestAttempt.Reason != "update" || got.LatestAttempt.RevisionID != f.first.ID {
		t.Fatalf("first attempt = %+v", got.LatestAttempt)
	}

	second := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	f.promote(t, second)
	got := f.target(t, e)
	if got.Desired == nil || got.Desired.RevisionID != second.ID || got.State != pkgcatalogue.StateQueued {
		t.Fatalf("after promotion with an attempt in flight = %+v; want desired %s and the earlier attempt still queued", got, second.ID)
	}
	if result := f.reconcile(t); result.Queued != 0 {
		t.Fatalf("reconcile overlapped the earlier attempt: %+v", result)
	}
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateUpdatePending || got.Observation.Version == nil || *got.Observation.Version != "1.2.3" {
		t.Fatalf("after the earlier attempt verified = %+v; want update-pending to 1.2.4", got)
	}
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("update to the promoted revision not queued: %+v", result)
	}
	rows, err := f.h.MigrationPool().Query(f.ctx, `SELECT a.revision_id::text, d.package_url, encode(d.package_sha256,'hex') FROM mdm_package_catalogue_delivery_attempts a
 JOIN mdm_enterprise_application_deliveries d ON d.id=a.delivery_id WHERE a.enrolment_id=$1 ORDER BY a.queued_at`, e)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := []pkgcatalogue.Revision{f.first, second}
	index := 0
	for rows.Next() {
		var revision, url, digest string
		if err := rows.Scan(&revision, &url, &digest); err != nil {
			t.Fatal(err)
		}
		if index >= len(want) || revision != want[index].ID || digest != want[index].PackageSHA256 || !strings.Contains(url, want[index].ID) {
			t.Fatalf("attempt %d binds %s %s %s; want revision %+v", index, revision, url, digest, want[index])
		}
		index++
	}
	if index != 2 {
		t.Fatalf("attempts = %d, want 2", index)
	}

	// A fixed assignment to the earlier revision on the same Mac conflicts
	// with the group's follow-approved one: nothing more is queued.
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	if got := f.target(t, e); got.State != pkgcatalogue.StateConflict || got.Desired != nil || len(got.AssignmentIDs) != 2 {
		t.Fatalf("differing assignments = %+v; want conflict", got)
	}
}

// AC4: ineligible enrolments are reported with a closed reason and get no
// delivery; delivery stays off where no package origin is configured.
func TestReconcileReportsIneligibleTargetsAndQueuesNothing(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	withoutRights := f.mac(t, 1)
	disabled := f.mac(t, 8191)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, disabled); err != nil {
		t.Fatal(err)
	}
	for _, e := range []uuid.UUID{withoutRights, disabled} {
		assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	}
	result := f.reconcile(t)
	if result.Queued != 0 || result.InventoryRequested != 0 {
		t.Fatalf("ineligible reconcile = %+v", result)
	}
	for e, reason := range map[uuid.UUID]string{withoutRights: pkgcatalogue.IneligibleRights, disabled: pkgcatalogue.IneligibleEnrolmentDisabled} {
		got := f.target(t, e)
		if got.State != pkgcatalogue.StateIneligible || got.IneligibleReason == nil || *got.IneligibleReason != reason || f.deliveries(t, e) != 0 {
			t.Fatalf("%s = %+v; want ineligible %s", e, got, reason)
		}
	}

	dark, err := pkgcatalogue.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dark.Reconcile(f.ctx, f.owner, f.item, ""); !errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable) {
		t.Fatalf("reconcile without delivery = %v; want ErrDeliveryUnavailable", err)
	}
	status, err := dark.ReadAssignmentStatus(f.ctx, f.auditor, f.item, "")
	if err != nil || status.Delivery != "unavailable" || len(status.Targets) != 2 {
		t.Fatalf("status without delivery = %+v %v", status, err)
	}
}

// AC4: assignments are recorded once per target and intent, audited, and
// withdrawn once; changed intent conflicts; an auditor reads but cannot set.
func TestAssignmentsReplayConflictAndWithdrawOnce(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	unapproved, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Payload = []byte("inert, unapproved\n") })), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixed := pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID}
	if _, _, err := f.service.SetAssignment(f.ctx, f.auditor, f.item, fixed); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("auditor set = %v; want ErrForbidden", err)
	}
	unapprovedInput := fixed
	unapprovedInput.RevisionID = unapproved.ID
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, unapprovedInput); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("unapproved fixed revision = %v; want ErrConflict", err)
	}
	for _, invalid := range []pkgcatalogue.AssignmentInput{
		{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved, RevisionID: f.first.ID},
		{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed},
		{TargetKind: "device", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved},
		{TargetKind: "enrolment", TargetID: strings.ToUpper(e.String()), VersionPolicy: pkgcatalogue.PolicyFollowApproved},
	} {
		if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, invalid); !errors.Is(err, pkgcatalogue.ErrInvalid) {
			t.Fatalf("invalid %+v = %v; want ErrInvalid", invalid, err)
		}
	}
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: "group", TargetID: uuid.NewString(), VersionPolicy: pkgcatalogue.PolicyFollowApproved}); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("unknown group = %v; want ErrNotFound", err)
	}
	first, created, err := f.service.SetAssignment(f.ctx, f.owner, f.item, fixed)
	if err != nil || !created {
		t.Fatalf("set = %v created=%t", err, created)
	}
	replay, created, err := f.service.SetAssignment(f.ctx, f.owner, f.item, fixed)
	if err != nil || created || replay.ID != first.ID {
		t.Fatalf("replay = %+v created=%t %v", replay, created, err)
	}
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved}); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("changed intent = %v; want ErrConflict", err)
	}
	withdrawn, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(first.ID))
	if err != nil || withdrawn.WithdrawnAt == nil || withdrawn.WithdrawnByUserID == nil || *withdrawn.WithdrawnByUserID != f.owner.UserID {
		t.Fatalf("withdraw = %+v %v", withdrawn, err)
	}
	again, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(first.ID))
	if err != nil || again.WithdrawnAt == nil || !again.WithdrawnAt.Equal(*withdrawn.WithdrawnAt) {
		t.Fatalf("second withdraw = %+v %v", again, err)
	}
	follow, created, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved})
	if err != nil || !created || follow.ID == first.ID {
		t.Fatalf("new intent after withdrawal = %+v created=%t %v", follow, created, err)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateNoRevision || len(got.AssignmentIDs) != 1 || got.AssignmentIDs[0] != follow.ID {
		t.Fatalf("follow-approved before any promotion = %+v; want no-approved-revision", got)
	}
	list, err := f.service.ReadAssignments(f.ctx, f.auditor, f.item)
	if err != nil || len(list.Items) != 2 || list.Items[0].ID != follow.ID || list.Items[1].WithdrawnAt == nil {
		t.Fatalf("assignments = %+v %v", list, err)
	}
	for event, want := range map[string]int{"mdm.package-catalogue.assignment-set": 2, "mdm.package-catalogue.assignment-withdrawn": 1} {
		if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2 AND actor_user_id=$3`, event, f.item, f.owner.UserID); n != want {
			t.Fatalf("%s audits = %d, want %d", event, n, want)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.assignment-set' AND data->>'revisionId' = $1 AND data->>'versionPolicy'='fixed'`, f.first.ID); n != 1 {
		t.Fatalf("fixed assignment audit naming its revision = %d, want 1", n)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_package_catalogue_assignments SET version_policy='fixed' WHERE id=$1`, follow.ID); err == nil {
		t.Fatal("the application role changed an assignment's intent")
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_package_catalogue_assignments SET withdrawn_at=NULL, withdrawn_by_user_id=NULL WHERE id=$1`, first.ID); err == nil {
		t.Fatal("a withdrawal was undone")
	}
}

// assertConsoleFixtureShape keeps the console's assignment status fixture in
// step with the server: the same key paths and JSON types as the live read.
func assertConsoleFixtureShape(t *testing.T, live any, name string) {
	t.Helper()
	raw, err := json.Marshal(live)
	if err != nil {
		t.Fatal(err)
	}
	path := "../../httpapi/testdata/mdm-package-catalogue/" + name
	if os.Getenv("BREWMDM_WRITE_CATALOGUE_FIXTURE") == name {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, raw, "", "  "); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(pretty.Bytes(), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile(path) // #nosec G304 -- a fixed repository fixture name.
	if err != nil {
		t.Fatal(err)
	}
	if got, want := jsonShape(t, raw), jsonShape(t, fixture); !slices.Equal(got, want) {
		t.Fatalf("%s shape differs from the live read:\nlive:    %v\nfixture: %v", name, got, want)
	}
}

// jsonShape lists every key path of a JSON value with its JSON type.
func jsonShape(t *testing.T, raw []byte) []string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	var walk func(string, any)
	walk = func(path string, v any) {
		switch typed := v.(type) {
		case map[string]any:
			set[path+":object"] = true
			for key, child := range typed {
				walk(path+"."+key, child)
			}
		case []any:
			set[path+":array"] = true
			for _, child := range typed {
				walk(path+"[]", child)
			}
		case string:
			set[path+":string"] = true
		case float64:
			set[path+":number"] = true
		case bool:
			set[path+":boolean"] = true
		case nil:
			set[path+":null"] = true
		}
	}
	walk("", value)
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func hexString(raw []byte) string { return hex.EncodeToString(raw) }

// group creates a static device group whose current revision holds the
// enrolment as an agentless member.
func (f deliveryFixture) group(t *testing.T, e uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	digest := sha256.Sum256([]byte(e.String()))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, []any{id, "Catalogue " + id.String(), f.owner.UserID}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, []any{id, "Catalogue " + id.String(), digest[:], f.owner.UserID}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{id, e}},
	} {
		if _, err := tx.Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return id
}

// P1 (review): the enterprise verifier accepts ShortVersion or Version, so a
// delivery can verify on the other field. An item that targets
// CFBundleVersion is satisfied only by its own field.
func TestDeliveryVerificationCountsOnlyTheItemsVersionField(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	created, _, err := f.service.CreateItem(f.ctx, f.owner, pkgcatalogue.ItemInput{DisplayName: "Build Tool", InstallerIdentifier: "com.example.build.pkg", PublisherTeamID: flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: "com.example.build", TargetVersionField: "CFBundleVersion"})
	if err != nil {
		t.Fatal(err)
	}
	g := f
	g.item = uuid.MustParse(created.ID)
	revision := g.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Identifier, p.BundleID, p.ShortVersion, p.BundleVersion = "com.example.build.pkg", "com.example.build", "1.0", "200"
	})
	if revision.TargetVersion != "200" {
		t.Fatalf("revision target version = %s, want 200", revision.TargetVersion)
	}
	e := g.mac(t, 8191)
	assign(t, g, "enrolment", e, pkgcatalogue.PolicyFixed, revision.ID)
	g.reconcile(t)
	g.answerInventory(t, e, apps())
	if result := g.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	installUUID, _ := g.next(t, e)
	g.answer(t, e, installUUID, nil)
	verifyUUID, _ := g.next(t, e)
	// ShortVersion carries 200, the item's own field reports 199.
	g.answer(t, e, verifyUUID, apps(map[string]any{"Identifier": "com.example.build", "ShortVersion": "200", "Version": "199", "Installing": false}))
	got := g.target(t, e)
	if got.LatestAttempt == nil || got.LatestAttempt.Outcome != "verified" {
		t.Fatalf("the enterprise verifier's own reading = %+v; want verified (it matches either field)", got.LatestAttempt)
	}
	if got.Observation.Version == nil || *got.Observation.Version != "199" || got.State != pkgcatalogue.StateAwaitingInventory {
		t.Fatalf("assignment after a verification on the other field = %+v; want awaiting-inventory at observed 199", got)
	}
}

func TestManualReconcileComparesTheSelectedAssignmentVersion(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	item, _, err := f.service.CreateItem(f.ctx, f.owner, pkgcatalogue.ItemInput{DisplayName: "Build Tool", InstallerIdentifier: "com.example.build.pkg", PublisherTeamID: flatpkgtest.DefaultTeam,
		TargetBundleIdentifier: "com.example.build", TargetVersionField: "CFBundleVersion"})
	if err != nil {
		t.Fatal(err)
	}
	f.item = uuid.MustParse(item.ID)
	const desired = "200.0"
	revision := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Identifier, p.BundleID, p.ShortVersion, p.BundleVersion = "com.example.build.pkg", "com.example.build", "1.0", desired
	})
	if revision.TargetVersion != desired {
		t.Fatalf("admitted version = %q, want %q", revision.TargetVersion, desired)
	}
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, revision.ID)
	entry := func(short, build string) map[string]any {
		return map[string]any{"Identifier": "com.example.build", "ShortVersion": short, "Version": build}
	}
	// Run the update last so earlier cases exercise reconciliation without an
	// in-flight delivery masking the version decision.
	for _, tc := range []struct {
		name, state string
		answer      map[string]any
		queued      int
	}{
		{"padded equality", pkgcatalogue.StateVerified, apps(entry("199.0", "200")), 0},
		{"newer build", pkgcatalogue.StateNewerInstalled, apps(entry("199.0", "200.0.1")), 0},
		{"malformed suffix after an older component", pkgcatalogue.StateIncomparable, apps(entry("199.0", "199.0.beta")), 0},
		{"conflicting builds", pkgcatalogue.StateIncomparable, apps(entry("199.0", "199"), entry("199.0", "201")), 0},
		{"older build", pkgcatalogue.StateUpdatePending, apps(entry("201.0", "199")), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList")
			if err != nil {
				t.Fatal(err)
			}
			f.answer(t, mac, query.CommandUUID, tc.answer)
			if got := f.target(t, mac); got.State != tc.state {
				t.Fatalf("assignment status = %s, want %s", got.State, tc.state)
			}
			got := f.reconcile(t)
			if got.Queued != tc.queued || got.InventoryRequested != 0 || len(got.Failures) != 0 || f.deliveries(t, mac) != tc.queued {
				t.Fatalf("reconcile = %+v; want %d deliveries and no inventory request or failure", got, tc.queued)
			}
			if tc.queued == 1 {
				attempt := f.target(t, mac).LatestAttempt
				if attempt == nil || attempt.Reason != "update" || attempt.RevisionID != revision.ID || attempt.Delivery.ExpectedVersion != desired {
					t.Fatalf("queued attempt = %+v; want update of revision %s at exact version %s", attempt, revision.ID, desired)
				}
			}
		})
	}
}

// P1 (review): attempts belong to the authentication generation they were
// issued for. After the Mac authenticates again, an earlier in-flight
// attempt neither blocks nor satisfies the assignment, and the attempt bound
// starts again; attempt numbers keep counting so they stay unique.
func TestAttemptsFromAnEarlierGenerationNeitherBlockNorSatisfy(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	if got := f.target(t, e); got.State != pkgcatalogue.StateAcknowledged {
		t.Fatalf("before the new generation = %+v; want acknowledged", got)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	got := f.target(t, e)
	if got.LatestAttempt != nil || got.DesiredAttempts != 0 || got.State != pkgcatalogue.StateInstallPending {
		t.Fatalf("after a new generation = %+v / %+v; want no current attempt and install-pending", got, got.LatestAttempt)
	}
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 2 {
		t.Fatalf("reconcile for the new generation = %+v, deliveries %d; want one new delivery", result, f.deliveries(t, e))
	}
	got = f.target(t, e)
	if got.LatestAttempt == nil || got.LatestAttempt.Number != 2 || got.LatestAttempt.Reason != "retry" || got.DesiredAttempts != 1 || got.State != pkgcatalogue.StateQueued {
		t.Fatalf("new generation's attempt = %+v (desired attempts %d, state %s); want attempt 2 counted once for this generation", got.LatestAttempt, got.DesiredAttempts, got.State)
	}
}

// P2 (review): a refused attempt ends when the queue recorded its failure, not
// when it was queued, so an answer made between the two does not license a retry.
func TestRefusedAttemptWaitsForAnAnswerAfterItsFailure(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	installUUID, _ := f.next(t, e)
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": installUUID, "Status": "Error", "UDID": channel, "ErrorChain": []any{map[string]any{"ErrorCode": 12, "ErrorDomain": "MCInstallationErrorDomain"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Error", CommandUUID: installUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	// The inventory answer now dates from after the request but before the failure.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_command_results r SET received_at=(SELECT requested_at FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1)+interval '1 millisecond'
 FROM mdm_commands c WHERE c.id=r.command_id AND r.enrolment_id=$1 AND c.request_type='InstalledApplicationList'`, e); err != nil {
		t.Fatal(err)
	}
	got := f.target(t, e)
	if got.LatestAttempt == nil || got.LatestAttempt.Outcome != "refused" {
		t.Fatalf("attempt = %+v; want refused", got.LatestAttempt)
	}
	if got.State != pkgcatalogue.StateNotVerified {
		t.Fatalf("with an answer from before the failure = %+v; want not-verified", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || result.InventoryRequested != 1 {
		t.Fatalf("reconcile on a pre-failure answer = %+v; want only an inventory request", result)
	}
	f.answerInventory(t, e, apps())
	if got := f.target(t, e); got.State != pkgcatalogue.StateRetryPending {
		t.Fatalf("after an answer since the failure = %+v; want retry-pending", got)
	}
}

// failInstall has the Mac refuse the install it is next sent.
func (f deliveryFixture) failInstall(t *testing.T, e uuid.UUID) {
	t.Helper()
	installUUID, requestType := f.next(t, e)
	if requestType != "InstallEnterpriseApplication" {
		t.Fatalf("the Mac was sent %s, want the install", requestType)
	}
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": installUUID, "Status": "Error", "UDID": channel, "ErrorChain": []any{map[string]any{"ErrorCode": 12, "ErrorDomain": "MCInstallationErrorDomain"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Error", CommandUUID: installUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

// freshAbsence has the Mac answer a new inventory query with the app missing.
func (f deliveryFixture) freshAbsence(t *testing.T, e uuid.UUID) {
	t.Helper()
	if f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state IN ('queued','in_flight')`, e) == 0 {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
	}
	f.answerInventory(t, e, apps())
}

// #1562 AC1: moving the desired revision to different bytes with the same
// target version queues exactly one replacement; a fresh match is not a reason
// to retry that replacement.
func TestSameVersionRevisionChangeQueuesOneReplacement(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	f.promote(t, f.first)
	assign(t, f, "group", f.group(t, e), pkgcatalogue.PolicyFollowApproved, "")
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("install not queued: %+v", result)
	}
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("first revision = %+v; want verified", got)
	}

	second := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Payload = []byte("same version, different bytes") })
	if second.ID == f.first.ID || second.PackageSHA256 == f.first.PackageSHA256 || second.TargetVersion != f.first.TargetVersion {
		t.Fatalf("fixture revisions %+v and %+v must differ in bytes only", f.first, second)
	}
	f.promote(t, second)
	if got := f.target(t, e); got.Desired == nil || got.Desired.RevisionID != second.ID || got.State != pkgcatalogue.StateUpdatePending {
		t.Fatalf("after promotion = %+v; want update-pending for the replacement", got)
	}
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 2 {
		t.Fatalf("replacement not queued once: %+v, deliveries %d", result, f.deliveries(t, e))
	}
	if got := f.target(t, e); got.LatestAttempt == nil || got.LatestAttempt.RevisionID != second.ID || got.LatestAttempt.Reason != "update" {
		t.Fatalf("replacement attempt = %+v", got.LatestAttempt)
	}
	installUUID, _ = f.next(t, e)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ = f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("after the replacement = %+v; want verified", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || f.deliveries(t, e) != 2 {
		t.Fatalf("a matching inventory queued the replacement again: %+v, deliveries %d", result, f.deliveries(t, e))
	}
}

// #1562 AC2: the attempt budget belongs to one requirement period. Withdrawing
// and assigning again, or drift after a verified delivery, starts a new one.
func TestRetryBudgetIsPerRequirementPeriod(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	first := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	for attempt := 1; attempt <= 3; attempt++ {
		if result := f.reconcile(t); result.Queued != 1 {
			t.Fatalf("attempt %d not queued: %+v", attempt, result)
		}
		f.failInstall(t, e)
		f.reconcile(t)
		f.freshAbsence(t, e)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateRetryExhausted || got.DesiredAttempts != 3 {
		t.Fatalf("after three refusals = %+v; want retry-exhausted", got)
	}
	if result := f.reconcile(t); result.Queued != 0 {
		t.Fatalf("queued past the bound: %+v", result)
	}

	// Withdrawal and an explicit new assignment is a new requirement period.
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(first.ID)); err != nil {
		t.Fatal(err)
	}
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	if got := f.target(t, e); got.State == pkgcatalogue.StateRetryExhausted || got.DesiredAttempts != 0 {
		t.Fatalf("after reassignment = %+v; want a fresh attempt budget", got)
	}
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("reassignment did not queue: %+v", result)
	}
	// The new period's delivery succeeds; later drift gets a fresh budget too.
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("after the delivery = %+v; want verified", got)
	}
	f.freshAbsence(t, e)
	if got := f.target(t, e); got.State == pkgcatalogue.StateRetryExhausted || got.DesiredAttempts != 0 || got.State != pkgcatalogue.StateInstallPending {
		t.Fatalf("after drift = %+v; want install-pending with a fresh budget", got)
	}
}

func TestRetrySpentCatalogueDelivery(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	type retryService interface {
		RetryDeliveries(context.Context, auth.Session, uuid.UUID, uuid.UUID, []uuid.UUID) (int, error)
	}
	retry, ok := any(f.service).(retryService)
	if !ok {
		t.Fatal("there is no operation to reset a spent catalogue delivery")
	}
	one, two := f.mac(t, 8191), f.mac(t, 8191)
	f.promote(t, f.first)
	assignment := assign(t, f, "enrolment", one, pkgcatalogue.PolicyFixed, f.first.ID)
	other := assign(t, f, "group", f.group(t, two), pkgcatalogue.PolicyFollowApproved, "")
	f.reconcile(t)
	for _, enrolment := range []uuid.UUID{one, two} {
		f.answerInventory(t, enrolment, apps())
	}
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for range limits.AssignmentAttempts {
		if result := f.reconcile(t); result.Queued != 2 {
			t.Fatalf("want one attempt per enrolment: %+v", result)
		}
		for _, enrolment := range []uuid.UUID{one, two} {
			f.failInstall(t, enrolment)
		}
		f.reconcile(t)
		for _, enrolment := range []uuid.UUID{one, two} {
			f.freshAbsence(t, enrolment)
		}
	}
	oneStatus, twoStatus := f.target(t, one), f.target(t, two)
	if oneStatus.State != pkgcatalogue.StateRetryExhausted || twoStatus.State != pkgcatalogue.StateRetryExhausted || oneStatus.LatestAttempt.Outcome != "refused" {
		t.Fatalf("expected exhausted and refused: %+v, %+v", oneStatus, twoStatus)
	}
	var evidence struct {
		LatestAttempt struct {
			FailureReason string `json:"failureReason"`
		} `json:"latestAttempt"`
	}
	rawStatus, err := json.Marshal(oneStatus)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawStatus, &evidence); err != nil || !strings.Contains(evidence.LatestAttempt.FailureReason, "code 12") {
		t.Fatalf("last failure should show the device code: %q, %v", evidence.LatestAttempt.FailureReason, err)
	}
	a, b := uuid.MustParse(oneStatus.LatestAttempt.Delivery.ID), uuid.MustParse(twoStatus.LatestAttempt.Delivery.ID)
	if _, err := retry.RetryDeliveries(f.ctx, f.auditor, f.item, uuid.Nil, []uuid.UUID{a}); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("auditor retry: %v, want forbidden", err)
	}
	if n, err := retry.RetryDeliveries(f.ctx, f.owner, f.item, uuid.MustParse(other.ID), []uuid.UUID{a, b, b}); err != nil || n != 1 {
		t.Fatalf("assignment retry: %d, %v; want only the covered Mac", n, err)
	}
	if got := f.target(t, one); got.State != pkgcatalogue.StateRetryExhausted {
		t.Fatalf("unrelated Mac changed: %+v", got)
	}
	type resetResult struct {
		count int
		err   error
	}
	var calls sync.WaitGroup
	results := make(chan resetResult, 2)
	for range cap(results) {
		calls.Go(func() {
			n, err := retry.RetryDeliveries(f.ctx, f.owner, f.item, uuid.Nil, []uuid.UUID{a})
			results <- resetResult{n, err}
		})
	}
	calls.Wait()
	close(results)
	reset := 0
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		reset += result.count
	}
	if reset != 1 {
		t.Fatalf("concurrent single Mac retries reset %d times; want 1", reset)
	}
	if got := f.target(t, one); got.DesiredAttempts != 0 || got.LatestAttempt.Delivery.ID != a.String() || !slices.Contains(got.AssignmentIDs, assignment.ID) {
		t.Fatalf("reset changed assignment or lost its last failure: %+v", got)
	}
	if f.deliveries(t, one) != limits.AssignmentAttempts || f.deliveries(t, two) != limits.AssignmentAttempts {
		t.Fatal("reset must leave delivery to normal reconciliation")
	}
	if result := f.reconcile(t); result.Queued != 2 {
		t.Fatalf("normal reconcile did not resume: %+v", result)
	}
	if n, err := retry.RetryDeliveries(f.ctx, f.owner, f.item, uuid.MustParse(other.ID), []uuid.UUID{a, b}); err != nil || n != 0 {
		t.Fatalf("replayed reset changed the new attempts: %d, %v", n, err)
	}
	if result := f.reconcile(t); result.Queued != 0 || f.deliveries(t, one) != limits.AssignmentAttempts+1 || f.deliveries(t, two) != limits.AssignmentAttempts+1 {
		t.Fatalf("duplicate delivery after retry: %+v", result)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.delivery-retried' AND subject_id=$1 AND data->>'deliveryId' IN ($2,$3) AND data->>'revisionId'=$4`, f.item, a.String(), b.String(), f.first.ID); n != 2 {
		t.Fatalf("reset audit events: %d, want one per changed target for the wanted revision", n)
	}
	for attempt := range limits.AssignmentAttempts {
		if attempt != 0 && f.reconcile(t).Queued != 1 {
			t.Fatal("the group did not receive its renewed attempt")
		}
		f.failInstall(t, two)
		f.reconcile(t)
		f.freshAbsence(t, two)
	}
	spent := f.target(t, two)
	if spent.State != pkgcatalogue.StateRetryExhausted {
		t.Fatalf("renewed budget should still be bounded: %+v", spent)
	}
	second := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Payload = []byte("new wanted revision") })
	f.promote(t, second)
	if n, err := retry.RetryDeliveries(f.ctx, f.owner, f.item, uuid.MustParse(other.ID), []uuid.UUID{uuid.MustParse(spent.LatestAttempt.Delivery.ID)}); err != nil || n != 0 {
		t.Fatalf("after promotion the old, still-latest delivery must not be reset: %d, %v", n, err)
	}
}

// #1629 AC1/AC2: coverage that is continuous keeps its requirement period when
// the newest of overlapping assignments is withdrawn; earlier failures do not
// count again.
func TestWithdrawingRedundantCoverageKeepsTheRequirementPeriod(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	failedAttempt := func(attempt int) {
		t.Helper()
		if result := f.reconcile(t); result.Queued != 1 {
			t.Fatalf("attempt %d not queued: %+v", attempt, result)
		}
		f.failInstall(t, e)
		f.reconcile(t)
		f.freshAbsence(t, e)
	}
	failedAttempt(1)
	failedAttempt(2)

	// A group assignment of the same revision overlaps the direct one: a new
	// period starts, and the next failure is the first of it.
	redundant := assign(t, f, "group", f.group(t, e), pkgcatalogue.PolicyFixed, f.first.ID)
	if got := f.target(t, e); got.DesiredAttempts != 0 {
		t.Fatalf("after the overlapping assignment = %+v; want a fresh attempt budget", got)
	}
	failedAttempt(3)
	if got := f.target(t, e); got.DesiredAttempts != 1 {
		t.Fatalf("after one failure in the period = %+v; want 1 attempt", got)
	}

	// Withdrawing the newer, redundant assignment leaves the Mac covered
	// throughout, so the period stays and the two earlier failures stay out.
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(redundant.ID)); err != nil {
		t.Fatal(err)
	}
	if got := f.target(t, e); got.State == pkgcatalogue.StateRetryExhausted || got.DesiredAttempts != 1 {
		t.Fatalf("after the withdrawal = %+v; want the period kept with 1 attempt", got)
	}
	failedAttempt(4)
	if got := f.target(t, e); got.State == pkgcatalogue.StateRetryExhausted || got.DesiredAttempts != 2 {
		t.Fatalf("after a later failure = %+v; want 2 attempts, within the budget", got)
	}
}

// #1555 AC2: one enrolment's own failure is reported without aborting the page.
// Earlier deliveries stay committed and the queued count is still returned.
func TestReconcileReportsAnEnrolmentFailureAndCarriesOn(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	macs := []uuid.UUID{f.mac(t, 8191), f.mac(t, 8191)}
	slices.SortFunc(macs, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	for _, e := range macs {
		assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	}
	f.reconcile(t)
	for _, e := range macs {
		f.answerInventory(t, e, apps())
	}
	// The first enrolment of the page cannot record its attempt; the second can.
	for _, statement := range []string{
		`CREATE FUNCTION pkgcatalogue_injected_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected failure' USING ERRCODE = 'XX000'; END $$`,
		`CREATE TRIGGER pkgcatalogue_injected_failure BEFORE INSERT ON mdm_package_catalogue_delivery_attempts FOR EACH ROW WHEN (NEW.enrolment_id = '` + macs[0].String() + `') EXECUTE FUNCTION pkgcatalogue_injected_failure()`,
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	ctx := obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	result, err := f.service.Reconcile(ctx, f.owner, f.item, "")
	_, warning, found := strings.Cut(logs.String(), "package catalogue reconcile failed for one enrolment")
	if !found || !strings.Contains(warning, `"db.sqlstate":"XX000"`) || strings.Contains(logs.String(), "injected failure") || strings.Contains(logs.String(), `"error":`) {
		t.Fatalf("want only the SQLSTATE for the failed enrolment, got %s", &logs)
	}
	if err != nil {
		t.Fatalf("one enrolment's failure aborted the page: %v", err)
	}
	if result.Queued != 1 || len(result.Failures) != 1 || result.Failures[0].EnrolmentID != macs[0].String() || result.Failures[0].Code != pkgcatalogue.ReconcileFailureCode {
		t.Fatalf("result = queued %d failures %+v; want one queued and the first enrolment reported", result.Queued, result.Failures)
	}
	if len(result.Targets) != 1 || result.Targets[0].EnrolmentID != macs[1].String() || f.deliveries(t, macs[0]) != 0 || f.deliveries(t, macs[1]) != 1 {
		t.Fatalf("targets %+v, deliveries %d and %d; want only the second enrolment reconciled", result.Targets, f.deliveries(t, macs[0]), f.deliveries(t, macs[1]))
	}
	// Once the fault is gone the next reconcile queues the one that failed.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER pkgcatalogue_injected_failure ON mdm_package_catalogue_delivery_attempts`); err != nil {
		t.Fatal(err)
	}
	if result := f.reconcile(t); result.Queued != 1 || len(result.Failures) != 0 || f.deliveries(t, macs[0]) != 1 || f.deliveries(t, macs[1]) != 1 {
		t.Fatalf("after the fault = %+v; want the failed enrolment queued once and the other left alone", result)
	}
}

// #1555 AC3: a delivery of the same bundle that is in progress on the Mac wins,
// whichever path queued it (a one-off delivery, a cohort application assignment
// or an earlier catalogue attempt). Reconcile queues nothing beside it, never
// cancels it, and decides again from fresh inventory once it has ended.
func TestReconcileWaitsForAnotherDeliveryOfTheSameBundle(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	if got := f.target(t, e); got.State != pkgcatalogue.StateInstallPending {
		t.Fatalf("before the other delivery = %+v; want install-pending", got)
	}
	oneOff, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oneOff.Create(f.ctx, f.owner, appinstall.Input{EnrolmentID: e.String(), Package: appinstall.Package{URL: "https://packages.example.test/one-off.pkg", SHA256: sha256.Sum256([]byte("one-off package")), Size: 15},
		BundleIdentifier: "com.example.tool", ExpectedVersion: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateOtherDelivery || got.LatestAttempt != nil {
		t.Fatalf("with a one-off delivery queued = %+v; want other-delivery-in-progress", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || len(result.Failures) != 0 || f.deliveries(t, e) != 1 {
		t.Fatalf("reconcile beside a one-off delivery = %+v, deliveries %d; want nothing queued", result, f.deliveries(t, e))
	}
	// The one-off is sent and acknowledged: still in progress until verified.
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	if got := f.target(t, e); got.State != pkgcatalogue.StateOtherDelivery {
		t.Fatalf("with the one-off acknowledged = %+v; want other-delivery-in-progress", got)
	}
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps())
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_deadline=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := appinstall.SweepVerificationDeadlines(f.ctx, f.h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateInstallPending {
		t.Fatalf("after the one-off ended = %+v; want install-pending from the fresh absence", got)
	}
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 2 {
		t.Fatalf("reconcile after the one-off ended = %+v, deliveries %d; want one catalogue delivery", result, f.deliveries(t, e))
	}
}

// A one-off install closed because its requester lost access never reaches the
// Mac, so it must not hold back the standing assignment of the same bundle.
func TestReconcileContinuesAfterRequesterEndedDelivery(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	oneOff, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oneOff.Create(f.ctx, f.owner, appinstall.Input{EnrolmentID: e.String(), Package: appinstall.Package{URL: "https://packages.example.test/one-off.pkg", SHA256: sha256.Sum256([]byte("one-off package")), Size: 15},
		BundleIdentifier: "com.example.tool", ExpectedVersion: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"auditor", "owner"} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, f.owner.UserID, role); err != nil {
			t.Fatal(err)
		}
		if role == "auditor" {
			if reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"}); err != nil || reply.Command != nil {
				t.Fatalf("check-in after the requester lost access = %+v, %v; want no command", reply.Command, err)
			}
		}
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND closed_reason='requester-ended'`, e); n != 1 {
		t.Fatalf("requests closed for the requester = %d, want 1", n)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateInstallPending {
		t.Fatalf("after the one-off closed = %+v; want install-pending", got)
	}
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 2 {
		t.Fatalf("reconcile after the one-off closed = %+v, deliveries %d; want one catalogue delivery", result, f.deliveries(t, e))
	}
}

// #1562 review: the period boundary after a confirmed delivery does not depend
// on how many later inventory answers omit the app. Fifty-five later absences
// leave the earlier refusals behind the boundary.
func TestPeriodBoundarySurvivesManyLaterInventoryAnswers(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	for attempt := 1; attempt <= 2; attempt++ {
		if result := f.reconcile(t); result.Queued != 1 {
			t.Fatalf("attempt %d not queued: %+v", attempt, result)
		}
		f.failInstall(t, e)
		f.reconcile(t)
		f.freshAbsence(t, e)
	}
	if result := f.reconcile(t); result.Queued != 1 {
		t.Fatalf("third attempt not queued: %+v", result)
	}
	installUUID, _ := f.next(t, e)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified {
		t.Fatalf("after the third attempt = %+v; want verified", got)
	}
	for range 55 {
		f.freshAbsence(t, e)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateInstallPending || got.DesiredAttempts != 0 {
		t.Fatalf("after 55 later absences = %+v; want install-pending with a fresh budget", got)
	}
}

// #1555 review: an older delivery still awaiting verification is found behind
// any number of newer terminal ones, not only the newest twenty.
func TestReconcileFindsAnOlderDeliveryBehindManyTerminalOnes(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	oneOff, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for index := range 61 {
		if _, err := oneOff.Create(f.ctx, f.owner, appinstall.Input{EnrolmentID: e.String(), Package: appinstall.Package{URL: "https://packages.example.test/one-off.pkg", SHA256: sha256.Sum256([]byte("one-off package")), Size: 15},
			BundleIdentifier: "com.example.tool", ExpectedVersion: "1.2.3"}); err != nil {
			t.Fatalf("one-off %d: %v", index, err)
		}
	}
	// Everything but the oldest is parked, so only that one is in progress.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolment_queue queue SET state='parked',parked_at=clock_timestamp(),park_reason='test_superseded',updated_at=clock_timestamp()
 FROM mdm_commands command, mdm_enterprise_application_deliveries delivery
 WHERE queue.command_id=command.id AND command.command_uuid=delivery.command_uuid AND queue.enrolment_id=delivery.enrolment_id AND delivery.enrolment_id=$1
 AND delivery.id <> (SELECT id FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1 ORDER BY requested_at, id LIMIT 1)`, e); err != nil {
		t.Fatal(err)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateOtherDelivery {
		t.Fatalf("with the oldest one-off in progress behind 60 parked ones = %+v; want other-delivery-in-progress", got)
	}
	if result := f.reconcile(t); result.Queued != 0 || f.count(t, `SELECT count(*) FROM mdm_package_catalogue_delivery_attempts`) != 0 {
		t.Fatalf("reconcile queued beside it: %+v", result)
	}
}

func TestGroupAssignmentOwnsReconciledInstall(t *testing.T) {
	f := newDeliveryFixture(t)
	enrolment := f.mac(t, 8191)
	assign(t, f, "group", f.group(t, enrolment), pkgcatalogue.PolicyFixed, f.first.ID)
	if f.reconcile(t).InventoryRequested != 1 {
		t.Fatal("no inventory request")
	}
	f.answerInventory(t, enrolment, apps())
	if f.reconcile(t).Queued != 1 {
		t.Fatal("no assignment install")
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_commands c JOIN mdm_enrolment_queue q ON c.id=q.command_id
 JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='InstallEnterpriseApplication'
 AND c.requested_by_user_id IS NULL AND c.agent_use_id IS NULL AND d.requested_by_user_id=$2`, enrolment, f.owner.UserID); got != 1 {
		t.Fatalf("assignment commands with publisher on receipt only: %d", got)
	}
}

// Arrange an offer for only one of a limited
// Operator's two visible Macs. Show the item once with a count of one, refuse
// a mixed selection before any install, allow installing on the offered Mac,
// and refuse a retry once the offer is withdrawn.
func TestScopedOperatorPackageOfferCountMixedSelectionAndWithdrawal(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	offeredMac := f.mac(t, 8191)
	unofferedMac := f.mac(t, 8191)
	offeredGroup := f.group(t, offeredMac)
	unofferedGroup := f.group(t, unofferedMac)

	// Overlapping group also containing offeredMac must never duplicate the item or Mac.
	overlapGroup := f.group(t, offeredMac)

	limitedOp := session(f.ctx, t, f.h, "operator")
	f.limitUserToGroups(t, limitedOp.UserID, offeredGroup, unofferedGroup, overlapGroup)

	offer1, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID:       offeredGroup.String(),
		VersionPolicy: pkgcatalogue.PolicyFixed,
		RevisionID:    f.first.ID,
		Approval:      pkgcatalogue.ApprovalRequired,
	})
	if err != nil {
		t.Fatal(err)
	}
	offer2, _, err := f.service.SetSelfServiceOffer(f.ctx, f.owner, f.item, pkgcatalogue.OfferInput{
		GroupID:       overlapGroup.String(),
		VersionPolicy: pkgcatalogue.PolicyFixed,
		RevisionID:    f.first.ID,
		Approval:      pkgcatalogue.ApprovalRequired,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Show it once with an eligible Mac count of one.
	cat, err := f.service.ReadCatalogue(f.ctx, limitedOp)
	if err != nil {
		t.Fatalf("limited operator ReadCatalogue: %v", err)
	}
	if len(cat.Items) != 1 || cat.Items[0].ID != f.item.String() {
		t.Fatalf("limited operator catalogue items = %+v, want [%s] once", cat.Items, f.item)
	}
	eligible, err := f.service.EligibleEnrolments(f.ctx, limitedOp, f.item)
	if err != nil {
		t.Fatalf("limited operator EligibleEnrolments: %v", err)
	}
	if len(eligible) != 1 || eligible[0] != offeredMac {
		t.Fatalf("limited operator eligible Macs = %v, want [%s] (count 1)", eligible, offeredMac)
	}

	// Refuse a mixed selection (offered + unoffered visible Mac) before any install.
	if _, err := f.service.InstallOnMacs(f.ctx, limitedOp, []uuid.UUID{offeredMac, unofferedMac}, f.item, uuid.MustParse(f.first.ID), "mixed-selection-key"); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("mixed selection InstallOnMacs err = %v, want ErrForbidden", err)
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries`); got != 0 {
		t.Fatalf("mixed selection queued %d deliveries, want 0", got)
	}

	// Offered Mac alone succeeds; duplicate IDs from overlapping groups queue once.
	deliveries, err := f.service.InstallOnMacs(f.ctx, limitedOp, []uuid.UUID{offeredMac, offeredMac}, f.item, uuid.MustParse(f.first.ID), "offered-dedup-key")
	if err != nil {
		t.Fatalf("offered Mac InstallOnMacs: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("deduplicated offered Mac queued %d deliveries, want 1", len(deliveries))
	}

	// Withdraw both offers before retry and expect refusal with nothing queued.
	for _, id := range []string{offer1.ID, offer2.ID} {
		if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(id)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, offeredMac, f.item, uuid.MustParse(f.first.ID), "offered-dedup-key"); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("receipt replay after withdrawal = %v, want ErrNotFound", err)
	}
	if _, err := f.service.InstallOnMac(f.ctx, limitedOp, offeredMac, f.item, uuid.MustParse(f.first.ID), "retry-after-withdraw"); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("retry after offer withdrawal err = %v, want ErrNotFound", err)
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries`); got != 1 {
		t.Fatalf("after refused retry deliveries = %d, want 1", got)
	}
}
