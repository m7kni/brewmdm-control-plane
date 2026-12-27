package pkgcatalogue_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

const ignoreAllIdentifier, ignoreAllUUID = "com.brewmdm.third-party-patcher.app-auto-patch.preferences", "0b0f3f0a-5a0c-4d6e-9a51-3c7f2f1f9a10"

// ignoreAllProfile has the shape of the published preferences: one managed
// preference domain in which every title is ignored.
func ignoreAllProfile(t *testing.T) string {
	t.Helper()
	return patcherPreferences(t, ignoreAllUUID, nil)
}

func patcherPreferences(t *testing.T, profileUUID string, extra map[string]any) string {
	t.Helper()
	settings := map[string]any{
		"PayloadType": "xyz.techitout.appAutoPatch", "PayloadVersion": 1, "PayloadIdentifier": ignoreAllIdentifier + ".settings",
		"PayloadUUID": "5c2a4c62-7d0e-4d0b-8f0c-1f6c0f1f7a11", "PayloadDisplayName": "App Auto-Patch preferences", "IgnoredLabels": []any{"*"}, "SelfUpdateMethod": "Disabled",
	}
	maps.Copy(settings, extra)
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": ignoreAllIdentifier, "PayloadUUID": profileUUID,
		"PayloadDisplayName": "App Auto-Patch preferences", "PayloadScope": "System",
		"PayloadContent": []any{settings},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type rolloutFixture struct {
	deliveryFixture
	rollout *pkgcatalogue.DefinitionRollout
	review  *patcherReview
	defers  *rolloutDeferrals
}

// rolloutDeferrals counts the visits that the rollout put off to a later round.
// A tick that put one off still succeeds, so its warning is the only sign.
type rolloutDeferrals struct {
	slog.Handler
	count int
	then  func(count int) // called after each one, when set
}

func (d *rolloutDeferrals) Handle(ctx context.Context, record slog.Record) error {
	if strings.HasPrefix(record.Message, "patcher definition rollout deferred") {
		d.count++
		if d.then != nil {
			d.then(d.count)
		}
	}
	return d.Handler.Handle(ctx, record)
}

func (d *rolloutDeferrals) WithAttrs([]slog.Attr) slog.Handler { return d }
func (d *rolloutDeferrals) WithGroup(string) slog.Handler      { return d }

// patcherReview stands in for the server's check of an assignment's review. The
// synthetic reviews in these fixtures never match the content that it ships.
type patcherReview struct {
	needed  bool
	shipped func(context.Context, pgx.Tx, uuid.UUID) (bool, error) // used instead when set
}

func (r *patcherReview) check(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	if r.shipped != nil {
		return r.shipped(ctx, tx, enrolment)
	}
	return r.needed, nil
}

// newRolloutFixture composes the worker, profile store and queue as the server
// does, over synthetic packages.
func newRolloutFixture(t *testing.T) rolloutFixture {
	t.Helper()
	f, _ := newHostedFixture(t)
	review := &patcherReview{}
	f.service.SetPatcherReviewForTest(review.check)
	store := profiles.NewPostgresStore(f.h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{PatcherSendAllowed: pkgcatalogue.PatcherSendAllowedTx}).WithPatcherReview(review.check)
	f.queue = command.NewPostgresQueue(f.h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands).WithSecretMaterialiser(f.service)
	rollout, err := pkgcatalogue.NewDefinitionRollout(f.service, store)
	if err != nil {
		t.Fatal(err)
	}
	return rolloutFixture{f, rollout, review, &rolloutDeferrals{Handler: slog.Default().Handler()}}
}

// answerInventory answers the open app inventory query as the Mac, with its
// certificate: only an authenticated answer is kept as a standing inventory.
func (f rolloutFixture) answerInventory(t *testing.T, e uuid.UUID, body map[string]any) {
	t.Helper()
	f.answerStandingInventory(t, e, body)
}

// replyKind names what the queue sent, without dumping the command's bytes.
func replyKind(reply command.Reply) string {
	if reply.Command == nil {
		return "nothing"
	}
	return reply.Command.RequestType
}

// tick runs two whole rounds: a second visit must add nothing to the first.
// The rollout gives each visit little time and leaves a Mac that needs more to a
// later round. A busy host can make any visit that slow, so tick goes on, as the
// server does, until two rounds in a row put nothing off.
func (f rolloutFixture) tick(t *testing.T) {
	t.Helper()
	ctx := obs.WithLogger(f.ctx, slog.New(f.defers))
	for whole := 0; whole < 2; {
		before := f.defers.count
		err := f.rollout.Tick(ctx)
		switch {
		case err != nil && (f.ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded)):
			t.Fatalf("%v, after %d deferred visits", err, f.defers.count)
		case err != nil:
			whole = -1 // Out of time: the next round only finishes this one.
		case f.defers.count != before:
			whole = 0
		default:
			whole++
		}
	}
}

func (f rolloutFixture) expect(t *testing.T, e uuid.UUID, custody, decision, refusal string) {
	t.Helper()
	var gotCustody, gotDecision, gotRefusal string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT custody,decision_state,COALESCE(refusal_code,'') FROM third_party_patcher_enrolment_states WHERE enrolment_id=$1`, e).
		Scan(&gotCustody, &gotDecision, &gotRefusal); err != nil {
		t.Fatal(err)
	}
	if gotCustody != custody || gotDecision != decision || gotRefusal != refusal {
		t.Fatalf("rollout state = %s/%s/%q, want %s/%s/%q", gotCustody, gotDecision, gotRefusal, custody, decision, refusal)
	}
}

func (f rolloutFixture) commands(t *testing.T, e uuid.UUID, kind string) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type=$2`, e, kind)
}

// applyIgnoreAll installs the queued profile as the Mac: it acknowledges the
// install, then reports the profile in its own profile list.
func (f rolloutFixture) applyIgnoreAll(t *testing.T, e uuid.UUID) {
	t.Helper()
	install, kind := f.next(t, e)
	if kind != "InstallProfile" {
		t.Fatalf("the Mac was sent %s before the ignore-all profile", kind)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: install, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "ProfileList" {
		t.Fatalf("profile observation was not queued: %+v, %v", reply, err)
	}
	f.tick(t)
	if n := f.deliveries(t, e); n != 0 {
		t.Fatalf("an acknowledged but unobserved profile admitted %d deliveries", n)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": ignoreAllIdentifier, "PayloadUUID": ignoreAllUUID}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

func patcherApp() map[string]any {
	return map[string]any{"Identifier": aaprelease.Pinned().BundleIdentifier, "ShortVersion": "4.1.0", "Version": "160", "Installing": false}
}

// Recorded consent alone carries the reviewed files to the assigned Mac, in
// order: inventory, the ignore-all profile, then one hosted package.
func TestDefinitionRolloutQueuesReviewedFilesOnlyAfterIgnoreAll(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e, outside := f.mac(t, 8191), f.mac(t, 8191)
	assignment, revision, body := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)

	f.tick(t)
	f.expect(t, e, "none", "held", pkgcatalogue.RolloutInventoryRequired)
	if n := f.commands(t, e, "InstallProfile") + f.commands(t, e, "InstallEnterpriseApplication"); n != 0 {
		t.Fatalf("%d installs were queued before the Mac's apps were known", n)
	}
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "")
	if n := f.commands(t, e, "InstallProfile"); n != 1 {
		t.Fatalf("ignore-all installs = %d, want 1", n)
	}
	if n := f.deliveries(t, e); n != 0 {
		t.Fatalf("%d deliveries were recorded before the ignore-all profile applied", n)
	}
	f.applyIgnoreAll(t, e)
	f.tick(t)

	digest := sha256.Sum256(body)
	var delivery uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT d.id FROM mdm_enterprise_application_deliveries d
 JOIN third_party_patcher_definition_deliveries b ON b.id=d.definition_delivery_id AND b.enrolment_id=d.enrolment_id
 JOIN mdm_hosted_package_deliveries h ON h.delivery_id=d.id
 WHERE d.enrolment_id=$1 AND d.package_sha256=$2 AND d.package_size=$3 AND d.patcher_assignment_id=$4 AND b.definition_revision_id=$5
 AND d.bundle_identifier IS NULL AND d.expected_version IS NULL`, e, digest[:], len(body), assignment, revision).Scan(&delivery); err != nil {
		t.Fatalf("no recorded delivery of the approved package: %v", err)
	}
	if n := f.deliveries(t, e); n != 1 {
		t.Fatalf("deliveries = %d, want one", n)
	}
	commandUUID, manifestURL := f.sent(t, e)
	if id, _ := hostedParts(t, manifestURL, "manifest.plist"); id != delivery {
		t.Fatal("the command does not name the recorded delivery")
	}
	handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	response := hostedHTTP(f.ctx, handler, manifestURL, "")
	var manifest struct {
		Items []struct {
			Assets []struct {
				SHA256 string `plist:"sha256"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	if err := plist.Unmarshal(response.Body.Bytes(), &manifest); err != nil || response.Code != http.StatusOK || len(manifest.Items) != 1 ||
		len(manifest.Items[0].Assets) != 1 || manifest.Items[0].Assets[0].SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("the Mac cannot read the reviewed package's manifest: HTTP %d, %v", response.Code, err)
	}
	f.answered(t, e, commandUUID, "Acknowledged")
	f.tick(t)
	if n := f.deliveries(t, e); n != 1 {
		t.Fatalf("an acknowledged delivery was repeated: %d", n)
	}
	if n := f.count(t, `SELECT (SELECT count(*) FROM third_party_patcher_enrolment_states WHERE enrolment_id=$1)+(SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1)
 +(SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1)`, outside); n != 0 {
		t.Fatalf("the unassigned Mac has %d rollout records", n)
	}

	// Withdrawal takes the preferences off again. Neither the queued removal nor
	// its acknowledgement shows that they have gone.
	f.withdraw(t, assignment)
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
	f.removeIgnoreAll(t, e, "Acknowledged")
	f.tick(t)
	f.expect(t, e, "none", "withdrawn", "")
	if got := f.shown(t, e); got.State != "unassigned" || got.RolloutState != "withdrawn" {
		t.Fatalf("the completed withdrawal is not shown: %+v", got)
	}
	if n := f.deliveries(t, e) + f.commands(t, e, "RemoveProfile"); n != 2 {
		t.Fatalf("withdrawal left %d commands, want the one package and one removal", n)
	}
}

func (f rolloutFixture) withdraw(t *testing.T, assignment uuid.UUID) {
	t.Helper()
	f.exec(t, `UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$2,withdrawn_by_session_id=$3 WHERE id=$1`, assignment, f.owner.UserID, f.owner.ID)
}

// removeIgnoreAll answers the queued removal as the Mac, checks that the answer
// alone completes nothing, then reports a profile list without the profile.
func (f rolloutFixture) removeIgnoreAll(t *testing.T, e uuid.UUID, status string) {
	t.Helper()
	remove, kind := f.next(t, e)
	if kind != "RemoveProfile" {
		t.Fatalf("the Mac was sent %s, want the removal of the ignore-all profile", kind)
	}
	f.answered(t, e, remove, status)
	if status == "Error" {
		// Stand in for the last of the profile store's bounded retries.
		f.exec(t, `UPDATE mdm_profile_route_actions SET state='parked' WHERE action='remove'`)
	}
	f.tick(t)
	reason := "restrictions-remain"
	if status == "Error" {
		reason = "profile-removal-refused"
	}
	f.expect(t, e, "stopping", "withdrawal-pending", reason)
	var list string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='ProfileList' AND q.state IN ('queued','in_flight')`, e).Scan(&list); err != nil {
		t.Fatalf("the removal is not being checked on the Mac: %v", err)
	}
	f.answer(t, e, list, map[string]any{"ProfileList": []any{}})
}

// A Mac that refuses the removal is asked what it holds. A profile that is
// already absent completes the withdrawal; a later opt-in starts afresh.
func TestDefinitionRolloutCompletesARefusedRemovalFromTheProfileList(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.withdraw(t, assignment)
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", "restrictions-remain")
	f.removeIgnoreAll(t, e, "Error")
	f.tick(t)
	f.expect(t, e, "none", "withdrawn", "")

	f.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256)
 SELECT gen_random_uuid(),target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,clock_timestamp(),
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256
 FROM third_party_patcher_rollout_assignments WHERE id=$1`, assignment)
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "")
	if _, kind := f.next(t, e); kind != "InstallProfile" {
		t.Fatalf("a new opt-in sent %s, want the ignore-all profile again", kind)
	}
}

// The reviewed patcher follows only the Mac's own matching reading. Withdrawal
// then keeps the ignore-all preferences until the Mac no longer reports the app.
func TestDefinitionRolloutInstallsThePatcherAndWithdrawsItSafely(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)
	files, _ := f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
	f.report(t, token, definitionFixtureReading())
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "installer-pending")
	var installer uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT d.id FROM mdm_enterprise_application_deliveries d
 JOIN third_party_patcher_enrolment_states s ON s.installer_delivery_id=d.id AND s.enrolment_id=d.enrolment_id
 WHERE d.enrolment_id=$1 AND d.definition_delivery_id IS NULL AND d.patcher_assignment_id=$2 AND d.package_sha256=sha256('installer'::bytea)
  AND d.bundle_identifier=$3 AND d.expected_version='160'`, e, assignment, aaprelease.Pinned().BundleIdentifier).Scan(&installer); err != nil {
		t.Fatalf("the reviewed installer was not queued: %v", err)
	}
	install, manifestURL := f.sent(t, e)
	if id, _ := hostedParts(t, manifestURL, "manifest.plist"); id != installer {
		t.Fatal("the command does not name the installer delivery")
	}
	handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Items []struct {
			Assets []struct {
				URL string `plist:"url"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	response := hostedHTTP(f.ctx, handler, manifestURL, "")
	if err := plist.Unmarshal(response.Body.Bytes(), &manifest); err != nil || response.Code != http.StatusOK || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
		t.Fatalf("the Mac cannot read the installer manifest: HTTP %d, %v", response.Code, err)
	}
	packageURL := manifest.Items[0].Assets[0].URL
	if response := hostedHTTP(f.ctx, handler, packageURL, ""); response.Code != http.StatusOK || response.Body.String() != "installer" {
		t.Fatalf("installer HTTP %d; want the exact reviewed object", response.Code)
	}
	f.answered(t, e, install, "Acknowledged")
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "installer-pending")
	f.answerInventory(t, e, apps(patcherApp()))
	f.tick(t)
	f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutTitleReviewRequired)
	if got := f.shown(t, e); got.ObservedInstallation != "managed" {
		t.Fatalf("the installed patcher is not shown: %+v", got)
	}
	if n := f.deliveries(t, e); n != 2 {
		t.Fatalf("deliveries = %d, want the files and one installer", n)
	}

	f.withdraw(t, assignment)
	if response := hostedHTTP(f.ctx, handler, packageURL, ""); response.Code != http.StatusNotFound {
		t.Fatalf("a withdrawn installer is still served: HTTP %d", response.Code)
	}
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", "patcher-installed")
	removals := func(want int, why string) {
		t.Helper()
		if n := f.commands(t, e, "RemoveProfile"); n != want {
			t.Fatalf("%s: profile removals = %d, want %d", why, n, want)
		}
	}
	removals(0, "the patcher is still installed")
	f.elapse(t)
	f.ageStandingInventory(t, e, 2*time.Hour)
	f.tick(t)
	f.answerInventory(t, e, apps(patcherApp()))
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", "patcher-installed")
	removals(0, "a later inventory still shows the patcher")
	f.elapse(t)
	f.ageStandingInventory(t, e, 2*time.Hour)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", "restrictions-remain")
	removals(1, "the patcher has gone")
	f.removeIgnoreAll(t, e, "Acknowledged")
	f.tick(t)
	f.expect(t, e, "none", "withdrawn", "")
}

// report stores one reading of the packaged files as the paired agent.
func (f rolloutFixture) report(t *testing.T, token endpoint.SessionTokenDigest, files []thirdpartypatcher.DefinitionFile) {
	t.Helper()
	page, err := f.service.ListDefinitionFileScopes(f.ctx, token, uuid.Nil, false)
	if err != nil || len(page.Scopes) != 1 {
		t.Fatalf("scopes = %+v, %v; want one", page, err)
	}
	var now time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if err := f.service.AcceptDefinitionFileReport(f.ctx, token, pkgcatalogue.DefinitionFileReport{
		ScopeID: page.Scopes[0].ScopeID, AttemptID: page.Scopes[0].AttemptID, ObservedAt: now, Files: files}); err != nil {
		t.Fatal(err)
	}
}

func TestDefinitionRolloutLeavesAnIndependentInstallationAlone(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps(patcherApp()))
	f.tick(t)
	f.expect(t, e, "none", "held", pkgcatalogue.RolloutIndependentInstallation)
	if n := f.count(t, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1`, e) + f.deliveries(t, e); n != 0 {
		t.Fatalf("another manager's Mac has %d rollout records", n)
	}
	f.withdraw(t, assignment)
	f.tick(t)
	f.expect(t, e, "none", "unassigned", "")
}

// An inventory that shows the Mac's own patcher can arrive after work was
// queued. Nothing queued may then be sent, even before the rollout's next visit.
func TestDefinitionRolloutKeepsQueuedWorkFromAMacWithItsOwnPatcher(t *testing.T) {
	t.Parallel()
	for name, kind := range map[string]string{"preferences": "InstallProfile", "definition files": "InstallEnterpriseApplication"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e := f.mac(t, 8191)
			seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
			f.tick(t)
			f.answerInventory(t, e, apps())
			if kind == "InstallEnterpriseApplication" {
				f.tick(t)
				f.applyIgnoreAll(t, e)
			}
			// A second inventory query goes ahead of the work that is queued next.
			if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
				t.Fatal(err)
			}
			f.tick(t)
			if n := f.commands(t, e, kind); n != 1 {
				t.Fatalf("%s commands queued = %d, want 1", kind, n)
			}
			f.answerInventory(t, e, apps(patcherApp()))
			if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type=$2 AND q.sent_at IS NOT NULL`, e, kind); n != 0 {
				t.Fatalf("%s was sent to a Mac that had just reported its own patcher", kind)
			}
			f.tick(t)
			f.expect(t, e, "managed", "held", pkgcatalogue.RolloutIndependentInstallation)
			reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
			if err != nil || reply.Command != nil {
				t.Fatalf("a held Mac was sent work: %s, %v", replyKind(reply), err)
			}
		})
	}
}

// A queued installer does not make a patcher on the Mac this server's: only one
// that was sent can. It is then not sent, and withdrawal leaves the Mac's own
// patcher alone instead of waiting for it to go.
func TestDefinitionRolloutKeepsAQueuedInstallerFromAMacWithItsOwnPatcher(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)
	files, _ := f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
	f.report(t, token, definitionFixtureReading())
	// A second inventory query goes ahead of the installer that is queued next.
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "installer-pending")
	f.answerInventory(t, e, apps(patcherApp()))
	if n := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE d.enrolment_id=$1 AND d.definition_delivery_id IS NULL AND q.sent_at IS NOT NULL`, e); n != 0 {
		t.Fatal("the installer was sent to a Mac that had just reported its own patcher")
	}
	f.tick(t)
	f.expect(t, e, "managed", "held", pkgcatalogue.RolloutIndependentInstallation)
	if got := f.shown(t, e); got.ObservedInstallation != "independent" {
		t.Fatalf("the Mac's own patcher is shown as %q", got.ObservedInstallation)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("a held Mac was sent work: %+v, %v", reply, err)
	}
	f.withdraw(t, assignment)
	f.tick(t)
	f.expect(t, e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
}

// Retiring the reviewed definition files, or their catalogue item, ends the
// authority they gave. Nothing more is queued or sent for them, and the Mac
// settles in a state that says so.
func TestDefinitionRolloutEndsWhenTheDefinitionsAreRetired(t *testing.T) {
	t.Parallel()
	for name, retire := range map[string]string{
		"revision": `UPDATE mdm_package_catalogue_revisions SET retired_at=clock_timestamp() WHERE id=$1`,
		"item":     `UPDATE mdm_package_catalogue_items SET retired_at=clock_timestamp() WHERE id=(SELECT item_id FROM mdm_package_catalogue_revisions WHERE id=$1)`,
	} {
		for _, applied := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s applied=%t", name, applied), func(t *testing.T) {
				t.Parallel()
				f := newRolloutFixture(t)
				e := f.mac(t, 8191)
				_, revision, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
				f.tick(t)
				f.answerInventory(t, e, apps())
				f.tick(t)
				if applied {
					f.applyIgnoreAll(t, e)
				}
				f.exec(t, retire, revision)
				reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
				if err != nil || reply.Command != nil {
					t.Fatalf("work for retired definitions was sent: %s, %v", replyKind(reply), err)
				}
				f.tick(t)
				if applied {
					// The preferences are on the Mac, so it is not yet released.
					f.expect(t, e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutRestrictionsRemain)
				} else {
					f.expect(t, e, "none", "held", pkgcatalogue.RolloutConsentNotCurrent)
				}
				if n := f.deliveries(t, e); n != 0 {
					t.Fatalf("retired definitions were queued %d times", n)
				}
				service, err := thirdpartypatcher.NewService(f.h.ApplicationPool(), nil)
				if err != nil {
					t.Fatal(err)
				}
				snapshot, err := service.Assignments(f.ctx, f.owner)
				if err != nil || len(snapshot.Assignments) != 1 || snapshot.Assignments[0].DeliveryReady {
					t.Fatalf("assignments = %+v, %v; want one that is not ready to deliver", snapshot, err)
				}
			})
		}
	}
}

// A send needs the rollout's decision for this enrolment. After a Mac has
// authenticated again, the earlier decision says nothing about what it holds.
func TestDefinitionRolloutSendsNothingOnAnEarlierEnrolmentsDecision(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid()
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("preferences decided for an earlier enrolment were sent: %s, %v", replyKind(reply), err)
	}
}

// A profile that was never collected binds nothing: consent that ends first
// must stop it at the queue and release the Mac completely.
func TestDefinitionRolloutWithdrawnBeforeAnythingWasSent(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	assignment, _, _ := seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.withdraw(t, assignment)
	f.tick(t)
	f.expect(t, e, "none", "withdrawn", "")
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("a withdrawn profile was still sent: %+v, %v", reply, err)
	}
	f.tick(t)
	f.expect(t, e, "none", "withdrawn", "")
}

// elapse moves everything the rollout has recorded so far two hours back, so
// that each record keeps its order and distance from the others.
func (f rolloutFixture) elapse(t *testing.T) {
	t.Helper()
	if err := storepkg.WithTx(f.ctx, f.h.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		for _, table := range []string{"mdm_activation_lock_authentications", "third_party_patcher_profile_publications", "mdm_profile_route_actions", "mdm_enrolment_queue",
			"mdm_command_results", "third_party_patcher_definition_deliveries", "mdm_enterprise_application_deliveries", "third_party_patcher_file_observations", "third_party_patcher_enrolment_states",
			"third_party_patcher_enrolment_title_claims"} {
			var update string
			if err := tx.QueryRow(f.ctx, `SELECT format('UPDATE %I SET ',$1::text)||string_agg(format('%1$I=%1$I-interval ''2 hours''',column_name),',')
 FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 AND data_type='timestamp with time zone' AND is_generated='NEVER'`, table).Scan(&update); err != nil {
				return err
			}
			if _, err := tx.Exec(f.ctx, update); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// shown is what the console reads for the Mac.
func (f rolloutFixture) shown(t *testing.T, e uuid.UUID) thirdpartypatcher.AssignmentMac {
	t.Helper()
	service, err := thirdpartypatcher.NewService(f.h.ApplicationPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.Assignments(f.ctx, f.owner)
	if err != nil || len(snapshot.Macs) != 1 || snapshot.Macs[0].EnrolmentID != e.String() {
		t.Fatalf("assignments = %+v, %v; want the one Mac", snapshot, err)
	}
	return snapshot.Macs[0]
}

// Only the Mac's own recent matching reading confirms the files. A reading that
// shows them missing sends the package again; one that has grown old does not.
func TestDefinitionRolloutConfirmsFilesFromTheMacsOwnReading(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)
	if got := f.shown(t, e); got.DefinitionFiles != "" || got.DefinitionFilesObservedAt != nil {
		t.Fatalf("a queued package already shows files: %+v", got)
	}
	expect := func(step, files string, current bool, reason string, deliveries int) {
		t.Helper()
		f.tick(t)
		f.expect(t, e, "managed", "eligible", reason)
		if got := f.shown(t, e); got.DefinitionFiles != files || got.DefinitionFilesCurrent != current || (got.DefinitionFilesObservedAt == nil) != (files == pkgcatalogue.DefinitionFilesUnreported) {
			t.Fatalf("%s: the console shows %+v, want %s (current %t)", step, got, files, current)
		}
		if n := f.deliveries(t, e); n != deliveries {
			t.Fatalf("%s: deliveries = %d, want %d", step, n, deliveries)
		}
	}
	install, _ := f.sent(t, e)
	f.answered(t, e, install, "Acknowledged")
	expect("an acknowledged command", pkgcatalogue.DefinitionFilesUnreported, false, pkgcatalogue.RolloutFilesUnconfirmed, 1)

	reading := definitionFixtureReading()
	f.report(t, token, reading[:2])
	expect("a reading while the package may still be installing", pkgcatalogue.DefinitionFilesIncomplete, true, pkgcatalogue.RolloutFilesUnconfirmed, 1)
	f.elapse(t)
	expect("the same reading later", pkgcatalogue.DefinitionFilesIncomplete, false, pkgcatalogue.RolloutFilesUnconfirmed, 1)
	f.report(t, token, reading[:2])
	f.tick(t)
	if n := f.deliveries(t, e); n != 2 {
		t.Fatalf("a later reading without one file left %d deliveries, want a second", n)
	}
	install, _ = f.sent(t, e)
	f.answered(t, e, install, "Acknowledged")
	expect("a second acknowledged command", pkgcatalogue.DefinitionFilesUnreported, false, pkgcatalogue.RolloutFilesUnconfirmed, 2)
	f.report(t, token, reading)
	expect("a matching reading", pkgcatalogue.DefinitionFilesInstalled, true, "installer-pending", 3)
	f.elapse(t)
	expect("an old matching reading", pkgcatalogue.DefinitionFilesInstalled, false, pkgcatalogue.RolloutFilesUnconfirmed, 3)
}

// Both patcher packages refuse a personally owned Mac where they are queued,
// whatever selected it.
func TestDefinitionRolloutQueuesNoPackageForAUserEnrollment(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	f.exec(t, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, e)
	producer := f.rollout.ProducerForTest()
	for name, queue := range map[string]func(pgx.Tx, *mdmboundary.TargetMutationScope) (uuid.UUID, error){
		"definition files": func(tx pgx.Tx, scope *mdmboundary.TargetMutationScope) (uuid.UUID, error) {
			return producer.CreateDefinitionTx(f.ctx, tx, scope, e, uuid.New())
		},
		"installer": func(tx pgx.Tx, scope *mdmboundary.TargetMutationScope) (uuid.UUID, error) {
			return producer.CreatePatcherInstallerTx(f.ctx, tx, scope, appinstall.PatcherInstaller{Enrolment: e, Generation: uuid.New(), Assignment: uuid.New(), Publication: 1})
		},
	} {
		err := pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{e}})
			if err != nil {
				return err
			}
			_, err = queue(tx, scope)
			return err
		})
		if !errors.Is(err, userenrollment.ErrRefused) {
			t.Errorf("%s: err = %v, want refused as User Enrollment", name, err)
		}
	}
}
