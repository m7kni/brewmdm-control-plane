package pkgcatalogue_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

// titleReport follows one title from the Mac's agent to the title report. The
// rollout itself makes and ends the claim, so no authority is made up here.
type titleReport struct {
	*titleMac
	agent, reports http.Handler
	scope          reportingClientScope
	now            uint64
}

// newTitleReport starts title version 2.0 on a Mac that has version 1.0.
func newTitleReport(t *testing.T) *titleReport {
	t.Helper()
	m := newTitleMac(t, "2.0")
	m.activate(t)
	return reportOn(t, m)
}

// reportOn reads the report of a Mac whose title is active.
func reportOn(t *testing.T, m *titleMac) *titleReport {
	t.Helper()
	generator, err := report.NewPostgreSQLGenerator(m.h.ApplicationPool(), 10)
	if err != nil {
		t.Fatal(err)
	}
	r := &titleReport{titleMac: m, agent: m.appReportingRouter(t, reportingOrigin),
		reports: titlePatchRouter(t, m.deliveryFixture, generator, func() time.Time { return time.Now().UTC() })}
	r.scope = getAppScopes(t, r.agent, m.device, 1)[0]
	r.now = r.reportingSecond(t, r.scope.ScopeID)
	r.installed(t, "1.0")
	return r
}

// installed has the Mac answer an app inventory with this version of the title.
func (r *titleReport) installed(t *testing.T, version string) {
	t.Helper()
	if _, err := inventory.NewService(r.h.ApplicationPool()).Enqueue(r.ctx, r.owner, r.e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	r.answerStandingInventory(t, r.e, apps(r.app, map[string]any{"Identifier": "com.example.title", "ShortVersion": version, "Version": version, "Installing": false}))
}

// send posts what the Mac's agent read the given number of seconds ago.
func (r *titleReport) send(t *testing.T, ago uint64, evidence map[string]any, status int) {
	t.Helper()
	sendAppReporting(t, r.agent, r.device, reportingPatcher, appReportJSON(t, map[string]any{
		"protocolVersion": 1, "schemaId": "urn:brewmdm:protocol:patcher-progress-receipt:v1", "scopeId": r.scope.ScopeID.String(),
		"bundleIdentifier": r.scope.BundleIdentifier, "expectedPatcherRelease": r.scope.ExpectedPatcherRelease,
		"sampledAt": r.now - ago, "evidence": evidence}), status)
}

// detected is what the agent makes of a compliance.json whose lastDiscovery was
// the given number of seconds ago and whose pendingLabels name the title.
func (r *titleReport) detected(ago uint64) map[string]any {
	return map[string]any{"result": "observed", "stage": "detected", "observedAt": r.now - ago}
}

// request reads the title's report in the given format.
func (r *titleReport) request(t *testing.T, format string) *httptest.ResponseRecorder {
	t.Helper()
	now := time.Now().UTC()
	query := url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {now.Format(time.RFC3339Nano)}, "format": {format}, "titleId": {r.scope.ItemID.String()}}
	response := httptest.NewRecorder()
	r.reports.ServeHTTP(response, httptest.NewRequestWithContext(r.ctx, http.MethodGet, "/api/v1/reports/title-patch?"+query.Encode(), nil))
	return response
}

// expectRow requires these cells in the report's one row for the Mac, and returns
// the title's own row.
func (r *titleReport) expectRow(t *testing.T, when string, want map[string]any) report.Row {
	t.Helper()
	response := r.request(t, "json")
	var document report.Document
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil || response.Code != http.StatusOK || len(document.Rows) != 2 {
		t.Fatalf("%s: title report HTTP %d %s, %v", when, response.Code, response.Body, err)
	}
	for name, value := range want {
		if got := document.Rows[1][name]; got != value {
			t.Errorf("%s: %s = %v, want %v", when, name, got, value)
		}
	}
	return document.Rows[0]
}

func (r *titleReport) at(ago uint64) string {
	return time.Unix(int64(r.now-ago), 0).UTC().Format(time.RFC3339Nano) // #nosec G115 -- the fixture's current Unix second.
}

// The receipts below are what the Mac's agent makes of App Auto-Patch 4.1.0's
// published compliance.json (appautopatch.app/admin/companion-scripts/). That
// file has no field for a download: a label stays in pendingLabels until the app
// is installed, however often its download stops. A label whose check fails is in
// brokenLabels, which gives no time for the failure. The agent's own tests read
// the files; these prove what the server then shows.

// An update whose download was cut off is still only detected. The time shown is
// the discovery's, however recently the agent looked.
func TestTitleReportKeepsAnInterruptedDownloadPending(t *testing.T) {
	t.Parallel()
	r := newTitleReport(t)
	waiting := map[string]any{"patcherClaimState": "active", "patcherProgress": "detected", "patcherObservedAt": r.at(40),
		"installedVersion": "1.0", "desiredVersion": "2.0", "desiredPosition": "older", "confirmedInstalledAt": nil}
	r.send(t, 30, r.detected(40), http.StatusNoContent)
	r.expectRow(t, "before the download", waiting)
	r.send(t, 10, r.detected(40), http.StatusNoContent)
	if title := r.expectRow(t, "after the download stopped", waiting); title["olderThanDesired"] != float64(1) || title["desiredMatches"] != float64(0) {
		t.Fatalf("an interrupted download left the outdated Macs: %+v", title)
	}

	// App Auto-Patch stopped too: nothing newer comes, so the progress runs out.
	r.exec(t, `UPDATE mdm_app_reporting SET observed_at=observed_at-interval '2 hours' WHERE scope_id=$1`, r.scope.ScopeID)
	r.send(t, 0, map[string]any{"result": "stale", "observedAt": r.now - 40}, http.StatusNoContent)
	r.expectRow(t, "once the report is old", map[string]any{"patcherProgress": "unknown", "patcherObservedAt": nil, "desiredPosition": "older"})
}

// A receipt that App Auto-Patch leaves for an install shows as attempted or
// failed, in the page and in the export. Neither is an installed version.
func TestTitleReportShowsAttemptedAndFailedInstalls(t *testing.T) {
	t.Parallel()
	r := newTitleReport(t)
	r.send(t, 40, r.detected(50), http.StatusNoContent)
	for _, step := range []struct {
		stage string
		ago   uint64
	}{{"attempted", 30}, {"failed", 20}, {"attempted", 10}} {
		r.send(t, step.ago, map[string]any{"result": "observed", "stage": step.stage, "observedAt": r.now - step.ago}, http.StatusNoContent)
		title := r.expectRow(t, "after an install that "+step.stage, map[string]any{"patcherClaimState": "active", "patcherProgress": step.stage,
			"patcherObservedAt": r.at(step.ago), "installedVersion": "1.0", "desiredPosition": "older", "confirmedInstalledAt": nil})
		if title["olderThanDesired"] != float64(1) || title["desiredMatches"] != float64(0) {
			t.Fatalf("%s counted as an installed update: %+v", step.stage, title)
		}
		records, err := csv.NewReader(r.request(t, "csv").Body).ReadAll()
		if err != nil || len(records) != 3 {
			t.Fatalf("title report CSV: %q, %v", records, err)
		}
		if column := slices.Index(records[0], "patcherProgress"); column < 0 || records[2][column] != step.stage {
			t.Fatalf("the export does not show %s: %q", step.stage, records)
		}
	}
}

// Only the inventory confirms an update, and only one taken after the Mac held
// the title's preferences. App Auto-Patch's own report never does.
func TestTitleReportConfirmsAnUpdateByInventory(t *testing.T) {
	t.Parallel()
	r := newTitleReport(t)
	r.send(t, 30, r.detected(40), http.StatusNoContent)
	r.installed(t, "2.0")
	var observed time.Time
	if err := r.h.ApplicationPool().QueryRow(r.ctx, `SELECT max(received_at) FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1`, r.e).Scan(&observed); err != nil {
		t.Fatal(err)
	}
	title := r.expectRow(t, "after the update", map[string]any{"patcherProgress": "detected", "installedVersion": "2.0", "desiredPosition": "matches",
		"confirmedInstalledAt": observed.UTC().Format(time.RFC3339Nano)})
	if title["desiredMatches"] != float64(1) || title["olderThanDesired"] != float64(0) {
		t.Fatalf("the updated Mac is not counted as matching: %+v", title)
	}
	// The same version seen before the title started was not an update by it.
	r.ageStandingInventory(t, r.e, time.Hour)
	r.expectRow(t, "with the app updated beforehand", map[string]any{"installedVersion": "2.0", "desiredPosition": "matches", "confirmedInstalledAt": nil})
}

// A label whose check fails is no longer known to be pending. That is neither a
// failed install nor an up-to-date app, and an earlier reading cannot undo it.
func TestTitleReportShowsAFailedDetectionAsUnknown(t *testing.T) {
	t.Parallel()
	r := newTitleReport(t)
	r.send(t, 30, r.detected(40), http.StatusNoContent)
	r.send(t, 10, map[string]any{"result": "unknown"}, http.StatusNoContent)
	unknown := map[string]any{"patcherClaimState": "active", "patcherProgress": "unknown", "patcherObservedAt": nil,
		"installedVersion": "1.0", "desiredPosition": "older", "confirmedInstalledAt": nil}
	r.expectRow(t, "after a failed detection", unknown)
	r.send(t, 20, r.detected(40), http.StatusNoContent)
	if title := r.expectRow(t, "after a delayed reading", unknown); title["eligibleMacs"] != float64(1) || title["olderThanDesired"] != float64(1) {
		t.Fatalf("a failed detection took the Mac out of the report: %+v", title)
	}
}

// A reading that arrives after consent ended is refused at every step of the
// withdrawal. An update that lands late shows in the inventory alone.
func TestTitleReportRefusesProgressAfterWithdrawal(t *testing.T) {
	t.Parallel()
	r := newTitleReport(t)
	r.send(t, 30, r.detected(40), http.StatusNoContent)
	r.expectRow(t, "before the withdrawal", map[string]any{"patcherProgress": "detected"})
	r.withdraw(t, r.assignment)
	r.send(t, 20, r.detected(25), http.StatusConflict)
	r.tick(t)
	r.claims(t, "stopping")
	r.send(t, 10, r.detected(15), http.StatusConflict)
	r.expectRow(t, "while the title stops", map[string]any{"patcherClaimState": "withdrawal-pending", "patcherProgress": "unknown", "patcherObservedAt": nil,
		"installedVersion": "1.0", "desiredPosition": "not-applicable"})
	r.poll(t)
	r.tick(t)
	r.claims(t, "released restrictions-restored")
	r.installed(t, "2.0")
	r.send(t, 0, r.detected(5), http.StatusConflict)
	title := r.expectRow(t, "after the withdrawal", map[string]any{"patcherClaimState": "withdrawn", "patcherProgress": "unknown", "patcherObservedAt": nil,
		"installedVersion": "2.0", "desiredPosition": "not-applicable", "confirmedInstalledAt": nil})
	if title["assignedTargets"] != float64(0) || title["desiredMatches"] != float64(0) {
		t.Fatalf("a withdrawn title still counts: %+v", title)
	}
}
