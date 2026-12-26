package report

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
)

type titlePatchReleaseTransport func(*http.Request) (*http.Response, error)

func (transport titlePatchReleaseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestTitlePatchReportKeepsUpstreamVersionFirstObservedTime(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startReportSchema(t).ApplicationPool()
	catalogue, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	shipped, err := titles.Shipped()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(shipped, func(title titles.Title) bool { return title.ID == "google-chrome" })
	if i < 0 || shipped[i].ReleaseSource == nil {
		t.Fatal("missing reviewed release source for the fixture")
	}
	title := shipped[i]
	version, status := "100.1.2", http.StatusServiceUnavailable
	catalogue.WithSourceClient(&http.Client{Transport: titlePatchReleaseTransport(func(request *http.Request) (*http.Response, error) {
		code, body := http.StatusNotFound, ""
		if request.URL.String() == title.ReleaseSource.DiscoveryURL {
			code = status
			body = fmt.Sprintf(`{"token":%q,"version":%q}`, title.ReleaseSource.Token, version)
		}
		return &http.Response{Request: request, StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	owner, item := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_package_catalogue_items
 (id, display_name, installer_identifier, publisher_team_id, target_bundle_identifier, target_version_field, created_by_user_id, created_at)
 VALUES ($1, 'Fixture App', $2, $3, $4, $5, $6, clock_timestamp())`, item, title.InstallerIdentifier, title.PublisherTeamID,
		title.TargetBundleIdentifier, title.TargetVersionField, owner); err != nil {
		t.Fatal(err)
	}
	generator, err := NewPostgreSQLGenerator(pool, 10)
	if err != nil {
		t.Fatal(err)
	}
	// Title patch reports are current snapshots even for a historical request window.
	end := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	window := Window{Start: end.Add(-time.Hour), End: end}
	assertReport := func(stage string, wantVersion, wantObserved any) {
		t.Helper()
		doc, err := generator.Generate(ctx, Inputs{Type: TitlePatch, TitleID: item, Window: window, GeneratedAt: time.Now().UTC()})
		if err != nil || len(doc.Rows) != 1 || doc.Rows[0]["kind"] != "title" || doc.Rows[0]["titleId"] != item {
			t.Fatalf("%s: report = %+v, %v; want one scoped title row", stage, doc, err)
		}
		if doc.Window != window || !doc.Availability.Complete || doc.Availability.RetentionHorizon != nil {
			t.Fatalf("%s: report should keep the requested window without applying history retention: %+v", stage, doc)
		}
		row := doc.Rows[0]
		if got, present := row["upstreamFirstObservedAt"]; !present || got != wantObserved {
			t.Errorf("%s: upstreamFirstObservedAt = %v (present: %t), want %v", stage, got, present, wantObserved)
		}
		if row["upstreamVersion"] != wantVersion || row["upstreamPublishedAt"] != nil {
			t.Fatalf("%s: upstream version/publication = %v / %v, want %v / null", stage, row["upstreamVersion"], row["upstreamPublishedAt"], wantVersion)
		}
	}
	const interval = time.Hour
	worker := pkgcatalogue.NewTitleReleaseChecker(catalogue, func(context.Context) (time.Duration, error) { return interval, nil })
	check := func(wantStatus string) *time.Time {
		t.Helper()
		// Make the fixture due without changing either evidence clock.
		if _, err := pool.Exec(ctx, `UPDATE mdm_package_catalogue_title_releases SET attempted_at = $1`, end); err != nil {
			t.Fatal(err)
		}
		if err := worker.CheckDue(ctx); err != nil {
			t.Fatal(err)
		}
		var state string
		var first *time.Time
		if err := pool.QueryRow(ctx, `SELECT status, latest_first_observed_at FROM mdm_package_catalogue_title_releases WHERE title_id = $1`, title.ID).Scan(&state, &first); err != nil {
			t.Fatal(err)
		}
		if state != wantStatus {
			t.Fatalf("release check status = %q, want %q", state, wantStatus)
		}
		return first
	}

	assertReport("before discovery", nil, nil)
	check("failed")
	assertReport("first check failed", nil, nil)
	status = http.StatusOK
	first := check("observed")
	if first == nil {
		t.Fatal("successful check did not record when the version was first observed")
	}
	assertReport("first discovery", version, first.UTC().Format(time.RFC3339Nano))
	check("observed")
	assertReport("same version rechecked", version, first.UTC().Format(time.RFC3339Nano))
	version = "100.1.3"
	advanced := check("observed")
	if advanced == nil || !advanced.After(*first) {
		t.Fatalf("new version first observed at %v, want a time after %v", advanced, first)
	}
	assertReport("new version discovered", version, advanced.UTC().Format(time.RFC3339Nano))
	status = http.StatusServiceUnavailable
	check("failed")
	assertReport("later check failed", version, advanced.UTC().Format(time.RFC3339Nano))
}
