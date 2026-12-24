package pkgcatalogue_test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

const (
	// The team that signs the app of the reviewed audacity3 definition, and the
	// team that signed that app before its publisher changed.
	reviewedAppTeam = "6EPAF2X3PR"
	formerAppTeam   = "AWEYX923UX"
	// The team that signs the title's installer package in the catalogue.
	installerTeam = "EXAMPLE001"
)

// newPublisherReport is a title report whose published review names the
// definitions that this server reviewed. The rollout needs the fixture's own
// files to start the title, so the review changes once it has started.
func newPublisherReport(t *testing.T) *titleReport {
	t.Helper()
	m := newLabelledTitleMac(t, "2.0", "audacity", "audacity3")
	m.activate(t)
	r := reportOn(t, m)
	review, err := json.Marshal(map[string]any{"definitions": thirdpartypatcher.CurrentDefinitionSource()})
	if err != nil {
		t.Fatal(err)
	}
	r.exec(t, `UPDATE third_party_patcher_profile_revisions SET settings=$1`, review)
	if n := r.count(t, `SELECT count(*) FROM mdm_package_catalogue_items WHERE id=$1 AND publisher_team_id=$2`, r.scope.ItemID, installerTeam); n != 1 {
		t.Fatal("the title's installer is not signed by the fixture's installer team")
	}
	return r
}

// sign posts a version 2 receipt: the progress and the signature that the Mac's
// agent read the given number of seconds ago.
func (r *titleReport) sign(t *testing.T, ago uint64, evidence, signature map[string]any) {
	t.Helper()
	sendAppReporting(t, r.agent, r.device, reportingPatcher, appReportJSON(t, map[string]any{
		"protocolVersion": 2, "schemaId": "urn:brewmdm:protocol:patcher-progress-receipt:v2", "scopeId": r.scope.ScopeID.String(),
		"bundleIdentifier": r.scope.BundleIdentifier, "expectedPatcherRelease": r.scope.ExpectedPatcherRelease,
		"sampledAt": r.now - ago, "evidence": evidence, "installedSignature": signature}), http.StatusNoContent)
}

func signedBy(team string) map[string]any {
	return map[string]any{"result": "signed", "teamIdentifier": team}
}

// onDevice is what the Mac's device record says about the title's publisher.
func (r *titleReport) onDevice(t *testing.T) *string {
	t.Helper()
	service, err := thirdpartypatcher.NewService(r.h.ApplicationPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	status, err := service.DeviceStatus(r.ctx, r.owner, r.e.String())
	if err != nil || len(status.Titles) != 1 {
		t.Fatalf("App Auto-Patch on the Mac: %+v, %v", status, err)
	}
	return status.Titles[0].PublisherChange
}

// expectChanged requires the publisher change, with both teams and the next step,
// in the report, its export and the device record.
func (r *titleReport) expectChanged(t *testing.T, when, installed string, ago uint64, position string) {
	t.Helper()
	change := thirdpartypatcher.PublisherChange{InstalledTeam: installed, ExpectedTeam: reviewedAppTeam}
	detail := change.Explanation()
	for _, part := range []string{installed, reviewedAppTeam, "publisher changed", "package from the catalogue"} {
		if !strings.Contains(detail, part) {
			t.Fatalf("%q does not name %q", detail, part)
		}
	}
	title := r.expectRow(t, when, map[string]any{"patcherProgress": "publisher-changed", "patcherObservedAt": r.at(ago), "patcherDetail": detail,
		"desiredPosition": position, "confirmedInstalledAt": nil})
	if title["desiredMatches"] != float64(0) {
		t.Errorf("%s: another publisher's app counts as current: %+v", when, title)
	}
	records, err := csv.NewReader(r.request(t, "csv").Body).ReadAll()
	if err != nil || len(records) != 3 {
		t.Fatalf("%s: title report CSV: %q, %v", when, records, err)
	}
	if column := slices.Index(records[0], "patcherDetail"); column < 0 || records[2][column] != detail {
		t.Errorf("%s: the export does not explain the change: %q", when, records)
	}
	if got := r.onDevice(t); got == nil || *got != detail {
		t.Errorf("%s: the device record says %v, want %q", when, got, detail)
	}
}

func (r *titleReport) expectProgress(t *testing.T, when, progress string, observed any) {
	t.Helper()
	r.expectRow(t, when, map[string]any{"patcherProgress": progress, "patcherObservedAt": observed, "patcherDetail": nil})
	if got := r.onDevice(t); got != nil {
		t.Errorf("%s: the device record says %q", when, *got)
	}
}

var noProgress = map[string]any{"result": "unknown"}

// App Auto-Patch excludes an app that another team signed and reports nothing
// pending. The Mac's own reading of the signature is what shows it.
func TestTitleReportShowsAPublisherChangeUntilTheAppIsReplaced(t *testing.T) {
	t.Parallel()
	r := newPublisherReport(t)
	r.sign(t, 50, noProgress, signedBy(formerAppTeam))
	r.expectChanged(t, "with the former publisher's app", formerAppTeam, 50, "older")
	r.installed(t, "2.0")
	r.expectChanged(t, "with the approved version from the former publisher", formerAppTeam, 50, "incomparable")
	r.installed(t, "3.0")
	r.expectChanged(t, "with a newer version from the former publisher", formerAppTeam, 50, "incomparable")

	r.installed(t, "2.0")
	r.sign(t, 40, noProgress, signedBy(reviewedAppTeam))
	r.expectProgress(t, "once the app is replaced", "unknown", nil)
	r.expectRow(t, "once the app is replaced", map[string]any{"desiredPosition": "matches"})
}

// The catalogue knows the team that signs the installer package. It is not the
// one that signs the app, so an app signed by it is another publisher's.
func TestTitleReportComparesTheAppTeamNotTheInstallerTeam(t *testing.T) {
	t.Parallel()
	r := newPublisherReport(t)
	r.sign(t, 50, r.detected(50), signedBy(reviewedAppTeam))
	r.expectProgress(t, "with the app the definition expects", "detected", r.at(50))
	r.sign(t, 40, r.detected(50), signedBy(installerTeam))
	r.expectChanged(t, "with an app signed by the installer's team", installerTeam, 40, "older")
}

// Only a fresh reading that names another team is evidence of another publisher.
func TestTitleReportNeverGuessesAPublisherChange(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		then func(*testing.T, *titleReport)
	}{
		{"unsigned", func(t *testing.T, r *titleReport) { r.sign(t, 40, noProgress, map[string]any{"result": "unsigned"}) }},
		{"unreadable", func(t *testing.T, r *titleReport) { r.sign(t, 40, noProgress, map[string]any{"result": "unreadable"}) }},
		{"an agent that sends no team", func(t *testing.T, r *titleReport) { r.send(t, 40, noProgress, http.StatusNoContent) }},
		{"two readings of one second that differ", func(t *testing.T, r *titleReport) { r.sign(t, 50, noProgress, signedBy(reviewedAppTeam)) }},
		{"an old reading", func(t *testing.T, r *titleReport) {
			r.exec(t, `UPDATE mdm_app_reporting SET sampled_at=sampled_at-interval '1 hour' WHERE scope_id=$1`, r.scope.ScopeID)
		}},
		{"definitions this server did not review", func(t *testing.T, r *titleReport) {
			r.exec(t, `UPDATE third_party_patcher_profile_revisions SET settings=jsonb_set(settings,'{definitions,Source}','"https://example.test/"')`)
		}},
		{"a reading for another scope", func(t *testing.T, r *titleReport) {
			r.exec(t, `UPDATE mdm_app_reporting SET binding=sha256('another'::bytea) WHERE scope_id=$1`, r.scope.ScopeID)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			r := newPublisherReport(t)
			r.sign(t, 50, noProgress, signedBy(formerAppTeam))
			r.expectChanged(t, "before", formerAppTeam, 50, "older")
			test.then(t, r)
			r.expectProgress(t, "after", "unknown", nil)
		})
	}
}

// The signature is as fresh as the sample, however old the patcher's own event
// is. Neither reading replaces the other.
func TestTitleReportKeepsTheSignatureBesideAnOldEvent(t *testing.T) {
	t.Parallel()
	r := newPublisherReport(t)
	r.sign(t, 50, r.detected(50), signedBy(reviewedAppTeam))
	stale := map[string]any{"result": "stale", "observedAt": r.now - 50}
	r.sign(t, 40, stale, signedBy(reviewedAppTeam))
	r.expectProgress(t, "after a stale event", "detected", r.at(50))
	r.sign(t, 30, stale, signedBy(formerAppTeam))
	r.expectChanged(t, "after a stale event with another team", formerAppTeam, 30, "older")
	r.sign(t, 35, noProgress, signedBy(reviewedAppTeam))
	r.expectChanged(t, "after a delayed reading", formerAppTeam, 30, "older")
}

// Two readings of one second that name different teams cannot both be right, however
// old the patcher event beside one of them is and whichever arrives first. The report
// then claims neither, until a later reading decides it.
func TestTitleReportClaimsNeitherOfTwoTeamsReadInOneSecond(t *testing.T) {
	t.Parallel()
	for name, old := range map[string]func(*titleReport) map[string]any{
		"stale event": func(r *titleReport) map[string]any {
			return map[string]any{"result": "stale", "observedAt": r.now - 50}
		},
		"event before last": func(r *titleReport) map[string]any { return r.detected(50) },
	} {
		for _, teams := range [][2]string{{formerAppTeam, reviewedAppTeam}, {reviewedAppTeam, formerAppTeam}} {
			for _, oldFirst := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s then %s, old first %t", name, teams[0], teams[1], oldFirst), func(t *testing.T) {
					t.Parallel()
					r := newPublisherReport(t)
					events := []map[string]any{r.detected(45), old(r)}
					if oldFirst {
						slices.Reverse(events)
					}
					first := func() { r.sign(t, 40, events[0], signedBy(teams[0])) }
					second := func() { r.sign(t, 40, events[1], signedBy(teams[1])) }
					first()
					second()
					r.expectProgress(t, "after both", "unknown", nil)
					first()
					second()
					r.expectProgress(t, "after both came again", "unknown", nil)
					r.sign(t, 30, r.detected(35), signedBy(formerAppTeam))
					r.expectChanged(t, "after a later reading", formerAppTeam, 30, "older")
				})
			}
		}
	}
}

// A receipt that comes again, or that agrees on the team, contradicts nothing.
func TestTitleReportKeepsTheTeamThatASecondReceiptConfirms(t *testing.T) {
	t.Parallel()
	r := newPublisherReport(t)
	stale := map[string]any{"result": "stale", "observedAt": r.now - 50}
	r.sign(t, 40, stale, signedBy(formerAppTeam))
	r.sign(t, 40, stale, signedBy(formerAppTeam))
	r.expectChanged(t, "after an exact retry", formerAppTeam, 40, "older")
	r.sign(t, 30, r.detected(45), signedBy(formerAppTeam))
	r.sign(t, 30, stale, signedBy(formerAppTeam))
	r.expectChanged(t, "after an old event with the same team", formerAppTeam, 30, "older")
}
