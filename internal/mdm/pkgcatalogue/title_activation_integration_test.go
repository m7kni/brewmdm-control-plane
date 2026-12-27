package pkgcatalogue_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

const titleProfileUUID = "7d1f0a52-3b5e-4c0e-8a55-9b1f6f1c2d33"

// titleMac is a Mac whose consent covers updating its one title.
type titleMac struct {
	claimMac
	token  endpoint.SessionTokenDigest
	device uuid.UUID
}

// newTitleMac takes a Mac to the point where it reports the reviewed patcher
// and has just confirmed the definition files. The rollout has not visited it
// since. version is the title's approved, active version, or "" for none.
func newTitleMac(t *testing.T, version string) *titleMac {
	t.Helper()
	return newLabelledTitleMac(t, version, "example", "example")
}

// newLabelledTitleMac assigns the title by a label that the reviewed definitions
// may know under another name, canonical, as they do for an alias.
func newLabelledTitleMac(t *testing.T, version, label, canonical string) *titleMac {
	t.Helper()
	m := &titleMac{claimMac: claimMac{rolloutFixture: newRolloutFixture(t), preferences: true}}
	m.service.SetPatcherReportingAuthority(pkgcatalogue.PatcherTitleGrants)
	m.e = m.mac(t, 8191)
	m.token, m.device = m.silentMac(t, m.e)
	titles := patcherPreferences(t, titleProfileUUID, map[string]any{"OptionalLabels": []any{canonical}})
	m.assignment, _, _ = seedLabelledConsent(t, m.deliveryFixture, m.e, []byte(ignoreAllProfile(t)), []byte(titles), false, label, canonical)
	if version != "" {
		m.approveTitle(t, version)
	}
	m.tick(t)
	m.answerInventory(t, m.e, apps())
	m.tick(t)
	m.applyIgnoreAll(t, m.e)
	m.tick(t)
	files, _ := m.sent(t, m.e)
	m.answered(t, m.e, files, "Acknowledged")
	m.report(t, m.token, definitionFixtureReading())
	m.step(t, "send")
	m.step(t, "accept")
	m.step(t, "160")
	return m
}

func (m *titleMac) approveTitle(t *testing.T, version string) {
	t.Helper()
	revision := uuid.New()
	m.exec(t, `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,target_short_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
 SELECT $1,id,(SELECT count(*)+1 FROM mdm_package_catalogue_revisions r WHERE r.item_id=i.id),sha256(convert_to('title '||$2::text,'UTF8')),5,$2,$2,$2,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$3,now(),$3,now()
 FROM mdm_package_catalogue_items i WHERE delivery_route='patcher'`, revision, version, m.owner.UserID)
	m.exec(t, `UPDATE mdm_package_catalogue_items SET active_revision_id=$1 WHERE delivery_route='patcher'`, revision)
}

// claims requires the Mac's claims, oldest first, as "state" or "released reason".
func (m *titleMac) claims(t *testing.T, want ...string) {
	t.Helper()
	rows, err := m.h.ApplicationPool().Query(m.ctx, `SELECT concat_ws(' ',state,release_reason) FROM third_party_patcher_enrolment_title_claims WHERE enrolment_id=$1 ORDER BY claimed_at`, m.e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("title claims = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("title claims = %q, want %q", got, want)
		}
	}
}

// holds requires the profile that is on the Mac.
func (m *titleMac) holds(t *testing.T, profile, when string) {
	t.Helper()
	if !m.preferences || m.profile != profile && (m.profile != "" || profile != ignoreAllUUID) {
		t.Fatalf("%s: the Mac holds profile %q, want %q", when, m.profile, profile)
	}
}

// reportable is what the Mac's agent is asked to report on for the patcher.
func (m *titleMac) reportable(t *testing.T) []pkgcatalogue.ReportingScope {
	t.Helper()
	page, err := m.service.ListAppReportingScopes(m.ctx, m.token, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	return page.Scopes
}

func (m *titleMac) activate(t *testing.T) {
	t.Helper()
	m.tick(t)
	m.poll(t)
	m.tick(t)
	m.claims(t, "active")
	m.holds(t, titleProfileUUID, "after activation")
	m.expect(t, m.e, "managed", "eligible", "")
}

// The title starts last: the app is claimed first, the preferences follow, and
// the agent is asked about it only once the Mac shows that it holds them.
func TestTitleActivationStartsTheReviewedTitle(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.claims(t)
	m.holds(t, ignoreAllUUID, "before the patcher was seen")
	m.tick(t)
	m.claims(t, "reserved")
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutTitlePending)
	if scopes := m.reportable(t); len(scopes) != 0 {
		t.Fatalf("the agent is asked about a title that has not started: %+v", scopes)
	}
	m.activate(t)
	scopes := m.reportable(t)
	if len(scopes) != 1 || scopes[0].Kind != pkgcatalogue.ReportPatcher || scopes[0].BundleIdentifier != "com.example.title" || scopes[0].TargetVersion != "2.0" ||
		scopes[0].PatcherLabel != "example" || scopes[0].ExpectedPatcherRelease != "4.1.0-160" {
		t.Fatalf("reporting scopes = %+v, want the one active title", scopes)
	}
	// The files stay readable, and a settled Mac is sent nothing more.
	m.report(t, m.token, definitionFixtureReading())
	installs := m.commands(t, m.e, "InstallProfile")
	m.tick(t)
	m.poll(t)
	if n := m.commands(t, m.e, "InstallProfile"); n != installs {
		t.Fatalf("profile installs went from %d to %d on a settled Mac", installs, n)
	}
	m.claims(t, "active")
}

// A Mac that is busy when the rollout visits is left to a later round, and that
// round starts its title. Here another transaction holds the Mac for two rounds.
func TestTitleActivationStartsOnceABusyMacIsFree(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	busy, err := m.h.AdminPool().Begin(m.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Rollback(m.ctx) }()
	if _, err := busy.Exec(m.ctx, `SELECT 1 FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1 FOR UPDATE OF d`, m.e); err != nil {
		t.Fatal(err)
	}
	deferred := m.defers.count
	m.defers.then = func(count int) {
		if count == deferred+2 {
			if err := busy.Rollback(m.ctx); err != nil {
				t.Error(err)
			}
		}
	}
	m.tick(t)
	if m.defers.count < deferred+2 {
		t.Fatalf("%d visits were put off, want at least 2", m.defers.count-deferred)
	}
	m.claims(t, "reserved")
	m.activate(t)
}

// The patcher reports a title under the label that its preferences name, which is
// the reviewed definition's own and not the alias the catalogue may use. The
// agent must be asked about that label, and its answer must reach the report.
func TestTitleActivationReportsAnAliasUnderItsDefinitionLabel(t *testing.T) {
	t.Parallel()
	m := newLabelledTitleMac(t, "2.0", "audacity", "audacity3")
	m.activate(t)
	agent := m.appReportingRouter(t, reportingOrigin)
	scope := getAppScopes(t, agent, m.device, 1)[0]
	if scope.PatcherLabel != "audacity3" {
		t.Fatalf("the agent is asked about label %q, but the preferences name audacity3", scope.PatcherLabel)
	}
	if n := m.count(t, `SELECT count(*) FROM third_party_patcher_enrolment_title_claims WHERE enrolment_id=$1 AND patcher_label='audacity'`, m.e); n != 1 {
		t.Fatal("the claim does not keep the reviewed alias")
	}
	sendAppReporting(t, agent, m.device, reportingPatcher, reportingClientReceipt(t, scope, m.reportingSecond(t, scope.ScopeID), "staged"), http.StatusNoContent)

	generator, err := report.NewPostgreSQLGenerator(m.h.ApplicationPool(), 10)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	query := url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {now.Format(time.RFC3339Nano)}, "format": {"json"}, "titleId": {scope.ItemID.String()}}
	response := httptest.NewRecorder()
	titlePatchRouter(t, m.deliveryFixture, generator, func() time.Time { return time.Now().UTC() }).
		ServeHTTP(response, httptest.NewRequestWithContext(m.ctx, http.MethodGet, "/api/v1/reports/title-patch?"+query.Encode(), nil))
	var document report.Document
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil || response.Code != http.StatusOK || len(document.Rows) != 2 {
		t.Fatalf("title report HTTP %d %s, %v", response.Code, response.Body, err)
	}
	if got := document.Rows[1]["patcherProgress"]; got != "staged" {
		t.Fatalf("reported progress = %v, want the Mac's staged", got)
	}
}

// Consent that ends stops the title before anything else is taken away.
func TestTitleActivationWithdrawsThroughIgnoreAll(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.withdraw(t, m.assignment)
	if scopes := m.reportable(t); len(scopes) != 0 {
		t.Fatalf("the agent is still asked about a withdrawn title: %+v", scopes)
	}
	m.tick(t)
	m.claims(t, "stopping")
	m.expect(t, m.e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutTitleStopping)
	if n := m.commands(t, m.e, "RemoveProfile"); n != 0 {
		t.Fatalf("profile removals = %d while the title may still be updated", n)
	}
	m.poll(t)
	m.holds(t, ignoreAllUUID, "after withdrawal")
	m.tick(t)
	m.claims(t, "released restrictions-restored")
	m.expect(t, m.e, "stopping", "withdrawal-pending", pkgcatalogue.RolloutPatcherInstalled)
	if n := m.commands(t, m.e, "RemoveProfile"); n != 0 {
		t.Fatalf("profile removals = %d while the patcher is installed", n)
	}
}

// Another route for the same app wins. The title starts again by itself once
// that route has ended.
func TestTitleActivationYieldsToAnotherRoute(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.exec(t, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES(gen_random_uuid(),'Same app','com.example.same.pkg','EXAMPLE001','COM.Example.Title','CFBundleVersion',$1,clock_timestamp())`, m.owner.UserID)
	m.exec(t, `INSERT INTO mdm_package_catalogue_assignments(id,item_id,target_kind,enrolment_id,version_policy,created_by_user_id,created_at)
 SELECT gen_random_uuid(),id,'enrolment',$1,'follow-approved',$2,clock_timestamp() FROM mdm_package_catalogue_items WHERE target_bundle_identifier='COM.Example.Title'`, m.e, m.owner.UserID)
	m.tick(t)
	m.claims(t, "stopping")
	m.expect(t, m.e, "managed", "held", pkgcatalogue.RolloutTitleManagedElsewhere)
	m.poll(t)
	m.holds(t, ignoreAllUUID, "while another route delivers the app")
	m.tick(t)
	m.claims(t, "released restrictions-restored")
	m.expect(t, m.e, "managed", "held", pkgcatalogue.RolloutTitleManagedElsewhere)

	m.exec(t, `UPDATE mdm_package_catalogue_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$2 WHERE enrolment_id=$1`, m.e, m.owner.UserID)
	m.tick(t)
	m.poll(t)
	m.tick(t)
	m.claims(t, "released restrictions-restored", "active")
	m.holds(t, titleProfileUUID, "after the other route ended")
}

// A patcher that is no longer this server's gives up the title too.
func TestTitleActivationStopsWhenThePatcherIsReplaced(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.step(t, "170")
	m.tick(t)
	m.poll(t)
	m.tick(t)
	m.claims(t, "released restrictions-restored")
	m.holds(t, ignoreAllUUID, "under someone else's patcher")
	m.expect(t, m.e, "managed", "held", pkgcatalogue.RolloutIndependentInstallation)
}

// A 3.x script reads the same preferences, so the title must not stay in them.
func TestTitleActivationStopsForAScriptPatcher(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.backgroundTasks(t, m.e, scriptPatcherTask())
	m.tick(t)
	m.claims(t, "stopping")
	m.expect(t, m.e, "managed", "held", pkgcatalogue.RolloutScriptInstallation)
	m.poll(t)
	m.holds(t, ignoreAllUUID, "beside a 3.x script")
	m.tick(t)
	m.claims(t, "released restrictions-restored")
	m.expect(t, m.e, "managed", "held", pkgcatalogue.RolloutScriptInstallation)
}

// The patcher runs the definition files, so other files end the title.
func TestTitleActivationStopsOnOtherDefinitionFiles(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.elapse(t)
	m.tick(t)
	m.claims(t, "active") // An old reading shows no change.
	m.report(t, m.token, definitionFixtureReading()[:2])
	m.tick(t)
	m.claims(t, "stopping")
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutTitleStopping)
	m.poll(t)
	m.holds(t, ignoreAllUUID, "with other definition files")
	m.tick(t)
	m.claims(t, "released restrictions-restored")
}

// The Mac may read other definition files after its title was reserved and then
// collect its commands before the rollout visits it again.
func TestTitleActivationIsNotSentOverOtherDefinitionFiles(t *testing.T) {
	t.Parallel()
	changed := definitionFixtureReading()
	changed[0].SHA256 = strings.Repeat("ab", 32)
	for name, reading := range map[string][]thirdpartypatcher.DefinitionFile{"missing": definitionFixtureReading()[:2], "changed": changed} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newTitleMac(t, "2.0")
			m.tick(t)
			m.claims(t, "reserved")
			m.report(t, m.token, reading)
			m.poll(t)
			m.holds(t, ignoreAllUUID, "with other definition files")
			m.tick(t)
			m.claims(t, "released profile-superseded")
			m.poll(t)
			m.holds(t, ignoreAllUUID, "after the title was given up")
		})
	}
}

// A claim names the version that was approved when it was made. Approving another
// one starts the title anew, so that the Mac is asked about the new version.
func TestTitleActivationFollowsTheApprovedVersion(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.approveTitle(t, "3.0")
	m.tick(t)
	m.claims(t, "stopping")
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutTitleStopping)
	m.poll(t)
	m.holds(t, ignoreAllUUID, "between two approved versions")
	m.tick(t)
	m.poll(t)
	m.tick(t)
	m.claims(t, "released restrictions-restored", "active")
	m.holds(t, titleProfileUUID, "for the new version")
	if scopes := m.reportable(t); len(scopes) != 1 || scopes[0].TargetVersion != "3.0" {
		t.Fatalf("reporting scopes = %+v, want the title at version 3.0", scopes)
	}
}

// A title that could not start again is not stopped for a new version.
func TestTitleActivationKeepsItsVersionUntilItCanRestart(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.review.needed = true
	m.approveTitle(t, "3.0")
	m.tick(t)
	m.claims(t, "active")
	m.review.needed = false
	m.ageStandingInventory(t, m.e, 25*time.Hour)
	m.tick(t)
	m.claims(t, "active")
	m.reports(t, m.app)
	m.tick(t)
	m.claims(t, "stopping")
}

// Without an approved version there is nothing to start the title for.
func TestTitleActivationKeepsItsVersionWhenNoneIsActive(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.exec(t, `UPDATE mdm_package_catalogue_items SET active_revision_id=NULL WHERE delivery_route='patcher'`)
	m.tick(t)
	m.claims(t, "active")
}

// alsoAssigned records the same review for a group that holds the Mac.
func (m *titleMac) alsoAssigned(t *testing.T) (assignment, group uuid.UUID) {
	t.Helper()
	assignment, group = uuid.New(), m.group(t, m.e)
	m.exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256,reviewed_title_preferences_sha256)
 SELECT $2,'group',$3,effect,publication_policy,created_by_user_id,created_by_session_id,clock_timestamp(),
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256,reviewed_title_preferences_sha256
 FROM third_party_patcher_rollout_assignments WHERE id=$1`, m.assignment, assignment, group)
	return assignment, group
}

// restarts takes the title through its stop and back to active, with the
// definition files sent and read again. ended is how many claims ended before.
func (m *titleMac) restarts(t *testing.T, ended int, later bool) {
	t.Helper()
	claims := func(last string) {
		t.Helper()
		want := make([]string, ended, ended+2)
		for i := range want {
			want[i] = "released restrictions-restored"
		}
		if last == "active" {
			want = append(want, "released restrictions-restored")
		}
		m.claims(t, append(want, last)...)
	}
	m.tick(t)
	claims("stopping")
	m.poll(t)
	m.holds(t, ignoreAllUUID, "while no reading can stop the title")
	if later {
		m.elapse(t)
	}
	m.installs = 0
	m.tick(t)
	m.poll(t)
	if m.installs != 1 {
		t.Fatalf("the Mac was sent %d packages, want the definition files again", m.installs)
	}
	m.report(t, m.token, definitionFixtureReading())
	m.tick(t)
	m.poll(t)
	m.tick(t)
	claims("active")
	m.holds(t, titleProfileUUID, "after the files were read again")
}

// The Mac reads the files that one assignment sent. When only another scope of
// the same review still covers the Mac, that reading has ended, so the title
// stops until the files are sent and read under the scope that is left.
func TestTitleActivationStopsWhenItsScopeChanges(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.alsoAssigned(t)
	m.tick(t)
	m.claims(t, "active") // The scope that sent the files still covers the Mac.
	m.withdraw(t, m.assignment)
	m.restarts(t, 0, false)
	m.report(t, m.token, definitionFixtureReading()[:2])
	m.tick(t)
	m.claims(t, "released restrictions-restored", "stopping")
}

// A Mac that comes back to an earlier scope does not count the files it was sent
// under that scope: another send has replaced them.
func TestTitleActivationSendsTheFilesAgainForAnEarlierScope(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	other := m.mac(t, 8191)
	m.activate(t)
	_, first := m.alsoAssigned(t)
	m.withdraw(t, m.assignment)
	m.restarts(t, 0, false)

	_, second := m.alsoAssigned(t)
	m.moveGroup(t, first, 2, other)
	m.restarts(t, 1, false)

	m.moveGroup(t, first, 3, m.e)
	m.tick(t)
	m.claims(t, "released restrictions-restored", "released restrictions-restored", "active")
	m.moveGroup(t, second, 2, other)
	m.restarts(t, 2, true)
}

// The scope that sent the files can end between the reservation and the Mac's
// poll. The review and the claim still stand, but no reading would stop the title.
func TestTitleActivationIsNotSentAfterItsScopeEnds(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.tick(t)
	m.claims(t, "reserved")
	m.alsoAssigned(t)
	m.withdraw(t, m.assignment)
	m.poll(t)
	m.holds(t, ignoreAllUUID, "after the scope that sent the files ended")
	m.tick(t)
	m.claims(t, "released profile-superseded")
}

// Another route can take the app between the reservation and the Mac's poll.
func TestTitleActivationIsNotSentOverAnotherRoute(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.tick(t)
	m.claims(t, "reserved")
	m.contestTitle(t, m.e)
	m.poll(t)
	m.holds(t, ignoreAllUUID, "while another route delivers the app")
	m.tick(t)
	m.claims(t, "released profile-superseded")
	m.expect(t, m.e, "managed", "held", pkgcatalogue.RolloutTitleManagedElsewhere)
}

// Preferences that never left for the Mac need no way back.
func TestTitleActivationEndsAnUnsentStartAtOnce(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.tick(t)
	m.claims(t, "reserved")
	m.withdraw(t, m.assignment)
	m.tick(t)
	m.claims(t, "released profile-superseded")
	m.poll(t)
	m.holds(t, ignoreAllUUID, "after a start that was never sent")
}

func TestTitleActivationEndsWithTheEnrolment(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	m.step(t, "authenticate")
	m.tick(t)
	m.claims(t, "released enrolment-reset")
}

// A title without an approved version has nothing to be updated to.
func TestTitleActivationWaitsForAnApprovedVersion(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "")
	m.tick(t)
	m.claims(t)
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutTitleVersionRequired)
	m.approveTitle(t, "2.0")
	m.activate(t)
}

// The database refuses the steps that the rollout never takes: a start without
// the Mac's proof, and an end while the Mac may still update the title.
func TestTitleClaimGuardsRefuseUnprovenSteps(t *testing.T) {
	t.Parallel()
	m := newTitleMac(t, "2.0")
	m.tick(t)
	m.claims(t, "reserved")
	refuse := func(why, statement string) {
		t.Helper()
		var refused *pgconn.PgError
		if _, err := m.h.ApplicationPool().Exec(m.ctx, statement, m.e); !errors.As(err, &refused) || refused.Code != "23514" {
			t.Errorf("%s: %v, want a check violation", why, err)
		}
	}
	refuse("active before the preferences applied", `UPDATE third_party_patcher_enrolment_title_claims SET state='active' WHERE enrolment_id=$1`)
	m.activate(t)
	refuse("released without stopping", `UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason='profile-superseded' WHERE enrolment_id=$1`)
	m.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE enrolment_id=$1`, m.e)
	for _, reason := range []string{"profile-superseded", "restrictions-restored", "enrolment-reset"} {
		refuse("released as "+reason, `UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason='`+reason+`' WHERE enrolment_id=$1`)
	}
}
