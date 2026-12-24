package pkgcatalogue_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

func TestScheduledReleaseCheckRecordsUpstreamVersionForTheTitlePatchReport(t *testing.T) {
	t.Parallel()
	h := startSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	service, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	shipped, err := titles.Shipped()
	if err != nil {
		t.Fatal(err)
	}
	var chrome titles.Title
	for _, title := range shipped {
		if title.ID == "google-chrome" {
			chrome = title
		}
	}
	if chrome.ReleaseSource == nil {
		t.Fatal("the reviewed Chrome title must carry a release source")
	}
	version, status, chromeRequests := "100.1.2", http.StatusOK, 0
	service.WithSourceClient(&http.Client{Transport: curatedFixtureTransport(func(req *http.Request) (*http.Response, error) {
		body, code := "", http.StatusNotFound
		if req.URL.String() == chrome.ReleaseSource.DiscoveryURL {
			chromeRequests++
			code = status
			body = fmt.Sprintf(`{"token":%q,"version":%q}`, chrome.ReleaseSource.Token, version)
		}
		// Every other reviewed source is unreachable in this fixture.
		return &http.Response{Request: req, StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})})

	owner := session(ctx, t, h, "owner")
	itemID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_package_catalogue_items
 (id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES ($1,'Browser',$2,$3,$4,$5,$6,clock_timestamp())`, itemID, chrome.InstallerIdentifier, chrome.PublisherTeamID,
		chrome.TargetBundleIdentifier, chrome.TargetVersionField, owner.UserID); err != nil {
		t.Fatal(err)
	}
	worker := pkgcatalogue.NewTitleReleaseChecker(service, func(context.Context) (time.Duration, error) { return time.Hour, nil })
	state := func() (statusValue string, latest *string, first, checked *time.Time, reason *string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT status, latest_version, latest_first_observed_at, checked_at, reason
 FROM mdm_package_catalogue_title_releases WHERE title_id = $1`, chrome.ID).Scan(&statusValue, &latest, &first, &checked, &reason); err != nil {
			t.Fatal(err)
		}
		return
	}
	age := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE mdm_package_catalogue_title_releases SET attempted_at = attempted_at - interval '2 hours'`); err != nil {
			t.Fatal(err)
		}
	}
	patchUpstream := func() any {
		t.Helper()
		generator, err := report.NewPostgreSQLGenerator(pool, 10)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		doc, err := generator.Generate(ctx, report.Inputs{Type: "title-patch", Window: report.Window{Start: now.Add(-time.Hour), End: now}, GeneratedAt: now})
		if err != nil || len(doc.Rows) != 1 || doc.Rows[0]["kind"] != "title" {
			t.Fatalf("title patch report = %+v, %v; want one title row", doc.Rows, err)
		}
		return doc.Rows[0]["upstreamVersion"]
	}

	if got := patchUpstream(); got != nil {
		t.Fatalf("before any check the report has no upstream version, got %v", got)
	}
	if err := worker.CheckDue(ctx); err != nil {
		t.Fatal(err)
	}
	state1, latest, first, checked, reason := state()
	if state1 != "observed" || latest == nil || *latest != "100.1.2" || first == nil || checked == nil || reason != nil {
		t.Fatalf("first check = %s %v %v %v %v; want an observed 100.1.2", state1, latest, first, checked, reason)
	}
	if got := patchUpstream(); got != "100.1.2" {
		t.Fatalf("report upstreamVersion = %v, want the observed 100.1.2", got)
	}
	if err := worker.CheckDue(ctx); err != nil || chromeRequests != 1 {
		t.Fatalf("a second round inside the interval fetched again: %d requests, %v", chromeRequests, err)
	}

	age()
	if err := worker.CheckDue(ctx); err != nil || chromeRequests != 2 {
		t.Fatalf("a due title was not checked: %d requests, %v", chromeRequests, err)
	}
	if _, _, again, _, _ := state(); again == nil || !again.Equal(*first) {
		t.Fatalf("an unchanged version must keep its first-observed time %v, got %v", first, again)
	}

	age()
	version = "100.1.3"
	if err := worker.CheckDue(ctx); err != nil {
		t.Fatal(err)
	}
	_, latest, advanced, _, _ := state()
	if latest == nil || *latest != "100.1.3" || advanced == nil || !advanced.After(*first) {
		t.Fatalf("an advanced version must replace the latest and restart its clock: %v %v", latest, advanced)
	}

	age()
	status = http.StatusInternalServerError
	if err := worker.CheckDue(ctx); err != nil {
		t.Fatal(err)
	}
	failed, kept, keptFirst, _, why := state()
	if failed != "failed" || why == nil || *why != "source-unavailable" || kept == nil || *kept != "100.1.3" || keptFirst == nil || !keptFirst.Equal(*advanced) {
		t.Fatalf("a failed check must record a safe reason and keep the last version: %s %v %v %v", failed, why, kept, keptFirst)
	}
	if got := patchUpstream(); got != "100.1.3" {
		t.Fatalf("a failed check must not blank the report's upstream version, got %v", got)
	}
	var versions, outcomes []string
	if err := pool.QueryRow(ctx, `SELECT array_agg(COALESCE(observed_version,'') ORDER BY attempted_at,id),
 array_agg(status || COALESCE(':' || reason,'') ORDER BY attempted_at,id)
 FROM mdm_package_catalogue_release_checks WHERE title_id=$1 AND trigger_kind='scheduled'`, chrome.ID).Scan(&versions, &outcomes); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(versions, []string{"100.1.2", "100.1.2", "100.1.3", ""}) ||
		!slices.Equal(outcomes, []string{"observed", "observed", "observed", "failed:source-unavailable"}) {
		t.Fatalf("scheduled history = versions %q, outcomes %q; want both observations of the first version, the advance and the failure", versions, outcomes)
	}
	reader := session(ctx, t, h, "auditor")
	history, err := service.ReadReleaseSource(ctx, reader, uuid.MustParse(itemID))
	if err != nil {
		t.Fatal(err)
	}
	var exposedVersions, exposedOutcomes []string
	for _, check := range history.Checks {
		if check.Trigger != "scheduled" || check.RevisionID != nil || check.CheckedAt.IsZero() {
			t.Fatalf("exposed check = %+v; want a timestamped scheduled metadata check", check)
		}
		version, outcome := "", check.Status
		if check.Version != nil {
			version = *check.Version
		}
		if check.Reason != nil {
			outcome += ":" + *check.Reason
		}
		exposedVersions = append(exposedVersions, version)
		exposedOutcomes = append(exposedOutcomes, outcome)
	}
	if !slices.Equal(exposedVersions, []string{"", "100.1.3", "100.1.2", "100.1.2"}) ||
		!slices.Equal(exposedOutcomes, []string{"failed:source-unavailable", "observed", "observed", "observed"}) {
		t.Fatalf("reader omitted or misordered scheduled checks: versions %q, outcomes %q", exposedVersions, exposedOutcomes)
	}
}
