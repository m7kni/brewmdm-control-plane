package advisory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPackageFindingsGroupLatestRefreshByCanonicalPackageAndDistinctDevice(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	firstDevice, firstObservation := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "first", "8.10.1")
	secondDevice, secondObservation := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "second", "8.10.0")
	refreshID := uuid.NewString()
	refreshed := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',$2,$2,$2)`, refreshID, refreshed); err != nil {
		t.Fatalf("seed refresh: %v", err)
	}
	for _, item := range []struct {
		deviceID, observationID, version, severity string
	}{
		{firstDevice, firstObservation, "8.10.1", "HIGH"},
		{secondDevice, secondObservation, "8.10.0", "CRITICAL"},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'formula','homebrew/core','curl',$4,'findings','OSS-Fuzz','curl','curated','test','v1')`, refreshID, item.deviceID, item.observationID, item.version); err != nil {
			t.Fatalf("seed assessment: %v", err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) VALUES ($1,$2,$3,'formula','homebrew/core','curl',$4,'OSV-A',$5,'[]'::jsonb,'8.10.2','osv.dev','curated')`, refreshID, item.deviceID, item.observationID, item.version, item.severity); err != nil {
			t.Fatalf("seed shared finding: %v", err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) VALUES ($1,$2,$3,'formula','homebrew/core','curl','8.10.1','OSV-B','MEDIUM','[]'::jsonb,NULL,'osv.dev','curated')`, refreshID, firstDevice, firstObservation); err != nil {
		t.Fatalf("seed second finding: %v", err)
	}

	page, err := NewReadService(harness.ApplicationPool(), 10).PackageFindings(ctx, owner)
	if err != nil {
		t.Fatalf("PackageFindings(): %v", err)
	}
	if page.Truncated || len(page.Items) != 2 {
		t.Fatalf("page = %#v, want two complete advisory rows", page)
	}
	first := page.Items[0]
	if first.Kind != "formula" || first.Identity != "homebrew/core/curl" || first.AdvisoryID != "OSV-A" || first.Severity != "CRITICAL" || !first.SeverityVaries || first.FixedVersion == nil || *first.FixedVersion != "8.10.2" || first.AffectedDevices != 2 || first.PackageAdvisories != 2 || first.PackageAffectedDevices != 2 {
		t.Fatalf("first package finding = %#v", first)
	}
	second := page.Items[1]
	if second.AdvisoryID != "OSV-B" || second.FixedVersion != nil || second.AffectedDevices != 1 || second.PackageAdvisories != 2 || second.PackageAffectedDevices != 2 {
		t.Fatalf("second package finding = %#v", second)
	}

	t.Run("selected token filters before counts and limits", func(t *testing.T) {
		pool := harness.ApplicationPool()
		person := uuid.NewString()
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, person); err != nil {
			t.Fatal(err)
		}
		group := testdb.DeviceAccessGroup(t, harness, owner.UserID, person, secondDevice)
		tokens, err := apitoken.NewService(pool)
		if err != nil {
			t.Fatal(err)
		}
		minted, err := tokens.EnableReadScopes().Mint(ctx, owner, apitoken.MintInput{
			Name: "Finding reader", ExpiresAt: time.Now().Add(time.Hour), Actions: []string{"vulnerabilities:read"},
			Scope: &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}},
		})
		if err != nil {
			t.Fatal(err)
		}
		session, err := tokens.AdmitSelected(ctx, minted.Secret, "vulnerabilities:read", "GET /api/v1/vulnerabilities/packages")
		if err != nil {
			t.Fatal(err)
		}
		reads := NewReadService(pool, 1)
		page, err := reads.PackageFindings(ctx, session)
		if err != nil || page.Truncated || len(page.Items) != 1 || page.Items[0].AdvisoryID != "OSV-A" || page.Items[0].AffectedDevices != 1 || page.Items[0].PackageAdvisories != 1 || page.Items[0].SeverityVaries {
			t.Fatalf("wrong group totals: %+v, %v", page, err)
		}
		overview, err := reads.Overview(ctx, session)
		if err != nil || overview.Truncated || overview.Coverage.AssessedInstallations != 1 || len(overview.Findings) != 1 || overview.Findings[0].InstalledVersion != "8.10.0" || overview.AppAssessments != nil {
			t.Fatalf("wrong scoped overview: %+v, %v", overview, err)
		}
		if _, err := reads.OpenFindingTrend(ctx, session); !errors.Is(err, ErrForbidden) {
			t.Fatalf("fleet-wide trend with selected groups: %v", err)
		}
		if _, err := pool.Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, group); err != nil {
			t.Fatal(err)
		}
		if page, err := reads.PackageFindings(ctx, session); err != nil || len(page.Items) != 0 || page.Truncated {
			t.Fatalf("findings after group deletion: %+v, %v", page, err)
		}
	})
}

func TestOverviewReturnsRecordedProviderFailureCount(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	pool := harness.ApplicationPool()
	attempt := time.Now().UTC().Truncate(time.Second)
	success := attempt.Add(-48 * time.Hour)
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','unavailable',$2,$2,$2)`, uuid.NewString(), attempt); err != nil {
		t.Fatalf("seed refresh: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE advisory_provider_health SET enabled=true,state='unavailable',last_attempt_at=$1,last_success_at=$2,consecutive_failures=7 WHERE provider='osv'`, attempt, success); err != nil {
		t.Fatalf("seed provider history: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE advisory_provider_health SET enabled=true,state='unavailable',last_attempt_at=$1 WHERE provider='nvd'`, attempt); err != nil {
		t.Fatalf("seed provider without success: %v", err)
	}

	overview, err := NewReadService(pool, 10).Overview(ctx, owner)
	if err != nil {
		t.Fatalf("Overview(): %v", err)
	}
	body, err := json.Marshal(overview)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Providers []struct {
			ProviderHealth
			ConsecutiveFailures *int64 `json:"consecutiveFailures"`
		}
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		status  ProviderHealthStatus
		count   int64
		success *time.Time
	}{
		"osv": {ProviderStale, 7, &success},
		"nvd": {ProviderFailing, 0, nil},
	}
	for _, provider := range wire.Providers {
		expected, ok := want[provider.Provider]
		if !ok {
			continue
		}
		if provider.ConsecutiveFailures == nil || *provider.ConsecutiveFailures != expected.count {
			t.Errorf("%s consecutiveFailures missing or incorrect (want %d): %s", provider.Provider, expected.count, body)
		}
		successMatches := provider.LastSuccessAt == nil && expected.success == nil ||
			provider.LastSuccessAt != nil && expected.success != nil && provider.LastSuccessAt.Equal(*expected.success)
		if provider.Status != expected.status || provider.LastAttemptAt == nil || !provider.LastAttemptAt.Equal(attempt) || !successMatches {
			t.Errorf("%s status or timestamps incorrect: %s", provider.Provider, body)
		}
		delete(want, provider.Provider)
	}
	if len(want) != 0 {
		t.Fatalf("expected providers missing from %s", body)
	}

	health, err := NewHealthReader(pool).Read(ctx)
	if err != nil {
		t.Fatalf("Read(): %v", err)
	}
	body, err = json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	var standalone []map[string]json.RawMessage
	if err := json.Unmarshal(body, &standalone); err != nil {
		t.Fatal(err)
	}
	for _, provider := range standalone {
		if _, ok := provider["consecutiveFailures"]; ok {
			t.Fatalf("standalone provider health must not expose the failure count: %s", body)
		}
	}
}

func TestOpenFindingTrendIncludesAvailableZeroAndOpenSnapshots(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "trend-device", "8.10.1")
	first := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	second := first.Add(time.Minute)
	firstRefresh, secondRefresh := uuid.NewString(), uuid.NewString()
	for _, item := range []struct {
		id string
		at time.Time
	}{{firstRefresh, first}, {secondRefresh, second}} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',$2,$2,$2)`, item.id, item.at); err != nil {
			t.Fatalf("seed refresh: %v", err)
		}
	}
	// The same advisory was reported against two installed versions of one formula.
	for _, version := range []string{"8.10.0", "8.10.1"} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'formula','homebrew/core','curl',$4,'findings','OSS-Fuzz','curl','curated','test','v1')`, firstRefresh, deviceID, observationID, version); err != nil {
			t.Fatalf("seed assessment: %v", err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) VALUES ($1,$2,$3,'formula','homebrew/core','curl',$4,'OSV-TREND','HIGH','[]'::jsonb,NULL,'osv.dev','curated')`, firstRefresh, deviceID, observationID, version); err != nil {
			t.Fatalf("seed finding: %v", err)
		}
	}
	trend, err := NewReadService(harness.ApplicationPool(), 10).OpenFindingTrend(ctx, owner)
	if err != nil || len(trend.Items) != 2 || trend.Items[0].OpenFindings != 1 || trend.Items[1].OpenFindings != 0 || !trend.Items[0].OccurredAt.Equal(first) || !trend.Items[1].OccurredAt.Equal(second) {
		t.Fatalf("OpenFindingTrend() = %#v, %v", trend, err)
	}
}

func TestOpenFindingTrendReturnsLatestAvailableWindow(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "trend-window-device", "8.10.1")
	pool := harness.ApplicationPool()
	oldest := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	tied := oldest.Add(time.Minute)
	newest := tied.Add(time.Minute)

	// Three available refreshes tie at the cutoff. Their counts distinguish their IDs in the response.
	for _, refresh := range []struct {
		id          string
		at          time.Time
		state       ProviderState
		advisoryIDs []string
	}{
		{"00000000-0000-4000-8000-000000000001", newest, ProviderAvailable, nil},
		{"00000000-0000-4000-8000-000000000005", tied, ProviderAvailable, []string{"OSV-TREND-A", "OSV-TREND-B"}},
		{"00000000-0000-4000-8000-000000000003", tied, ProviderAvailable, nil},
		{"00000000-0000-4000-8000-000000000006", oldest, ProviderAvailable, nil},
		{"00000000-0000-4000-8000-000000000004", tied, ProviderAvailable, []string{"OSV-TREND-A"}},
		{"00000000-0000-4000-8000-000000000002", newest.Add(time.Minute), ProviderUnavailable, nil},
		{"00000000-0000-4000-8000-000000000007", newest.Add(2 * time.Minute), ProviderDisabled, nil},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv',$2,$3,$3,$3)`, refresh.id, refresh.state, refresh.at); err != nil {
			t.Fatalf("seed refresh: %v", err)
		}
		if len(refresh.advisoryIDs) == 0 {
			continue
		}
		if _, err := pool.Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'formula','homebrew/core','curl','8.10.1','findings','OSS-Fuzz','curl','curated','test','v1')`, refresh.id, deviceID, observationID); err != nil {
			t.Fatalf("seed assessment: %v", err)
		}
		for _, advisoryID := range refresh.advisoryIDs {
			if _, err := pool.Exec(ctx, `INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,source,mapping_confidence) VALUES ($1,$2,$3,'formula','homebrew/core','curl','8.10.1',$4,'HIGH','[]'::jsonb,'osv.dev','curated')`, refresh.id, deviceID, observationID, advisoryID); err != nil {
				t.Fatalf("seed finding: %v", err)
			}
		}
	}

	all := []FindingTrendPoint{
		{OccurredAt: oldest},
		{OccurredAt: tied},
		{OccurredAt: tied, OpenFindings: 1},
		{OccurredAt: tied, OpenFindings: 2},
		{OccurredAt: newest},
	}
	for _, tc := range []struct {
		name  string
		limit uint64
		want  []FindingTrendPoint
	}{
		{"below_limit", 6, all},
		{"above_limit", 3, all[2:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trend, err := NewReadService(pool, tc.limit).OpenFindingTrend(ctx, owner)
			if err != nil {
				t.Fatalf("OpenFindingTrend(): %v", err)
			}
			if len(trend.Items) != len(tc.want) {
				t.Fatalf("trend length = %d, want %d", len(trend.Items), len(tc.want))
			}
			for i, want := range tc.want {
				got := trend.Items[i]
				if !got.OccurredAt.Equal(want.OccurredAt) || got.OpenFindings != want.OpenFindings {
					t.Errorf("trend point %d = %s (%d findings), want %s (%d findings)", i, got.OccurredAt.Format(time.RFC3339), got.OpenFindings, want.OccurredAt.Format(time.RFC3339), want.OpenFindings)
				}
			}
		})
	}
}

// advisoryAssessmentTokens returns the tokens of one refresh's assessment rows.
func advisoryAssessmentTokens(ctx context.Context, t *testing.T, harness *testdb.Harness, refreshID string) []string {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT token FROM advisory_package_assessments WHERE refresh_id=$1 ORDER BY token`, refreshID)
	if err != nil {
		t.Fatalf("read assessments: %v", err)
	}
	defer rows.Close()
	tokens := []string{}
	for rows.Next() {
		var token string
		if err := rows.Scan(&token); err != nil {
			t.Fatalf("scan assessment: %v", err)
		}
		tokens = append(tokens, token)
	}
	if rows.Err() != nil {
		t.Fatalf("read assessments: %v", rows.Err())
	}
	return tokens
}

type advisoryStoredSnapshot struct {
	trend    []FindingTrendPoint
	findings string
	headers  string
}

func snapshotAdvisoryStorage(ctx context.Context, t *testing.T, harness *testdb.Harness, owner auth.Session) advisoryStoredSnapshot {
	t.Helper()
	var snapshot advisoryStoredSnapshot
	trend, err := NewReadService(harness.ApplicationPool(), 100).OpenFindingTrend(ctx, owner)
	if err != nil {
		t.Fatalf("OpenFindingTrend: %v", err)
	}
	snapshot.trend = trend.Items
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT coalesce((SELECT string_agg(f::text, E'\n' ORDER BY f::text) FROM advisory_findings AS f), ''), coalesce((SELECT string_agg(r::text, E'\n' ORDER BY r::text) FROM advisory_refreshes AS r), '')`).Scan(&snapshot.findings, &snapshot.headers); err != nil {
		t.Fatalf("snapshot storage: %v", err)
	}
	return snapshot
}

func TestRefreshPrunesSupersededAssessmentsWithoutFindings(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	// One device: curl carries findings; sqlite, firefox and four fillers are clean or unmapped.
	seedAdvisoryFleet(ctx, t, harness, owner.UserID, 1, 4)
	provider := &fleetProvider{state: ProviderAvailable}
	service := &Service{pool: harness.ApplicationPool(), mapper: NewCuratedMapper(), provider: provider}
	allTokens := []string{"curl", "filler-1", "filler-2", "filler-3", "filler-4", "firefox", "sqlite"}

	// persist alone never prunes, so three refreshes accumulate their full copies.
	var refreshIDs []string
	for range 3 {
		packages, inventoryAsOf := fleetPackages(ctx, t, service)
		receipt, err := service.persist(ctx, packages, inventoryAsOf, provider.result())
		if err != nil {
			t.Fatalf("persist: %v", err)
		}
		refreshIDs = append(refreshIDs, receipt.ID)
	}
	for _, id := range refreshIDs {
		if got := advisoryAssessmentTokens(ctx, t, harness, id); !reflect.DeepEqual(got, allTokens) {
			t.Fatalf("before prune refresh %s holds %v, want all %v", id, got, allTokens)
		}
	}
	before := snapshotAdvisoryStorage(ctx, t, harness, owner)
	if len(before.trend) != 3 || before.trend[0].OpenFindings != 2 {
		t.Fatalf("trend before prune = %#v", before.trend)
	}

	pruned, err := service.pruneSupersededAssessments(ctx)
	if err != nil || pruned != 12 {
		t.Fatalf("pruneSupersededAssessments() = %d, %v; want 12 clean rows of the two older refreshes", pruned, err)
	}
	for _, id := range refreshIDs[:2] {
		if got := advisoryAssessmentTokens(ctx, t, harness, id); !reflect.DeepEqual(got, []string{"curl"}) {
			t.Errorf("superseded refresh %s holds %v, want only its finding-bearing curl row", id, got)
		}
	}
	if got := advisoryAssessmentTokens(ctx, t, harness, refreshIDs[2]); !reflect.DeepEqual(got, allTokens) {
		t.Errorf("newest refresh holds %v, want all %v", got, allTokens)
	}
	if after := snapshotAdvisoryStorage(ctx, t, harness, owner); !reflect.DeepEqual(after, before) {
		t.Fatalf("trend, findings or refresh headers changed by prune:\nbefore %#v\nafter  %#v", before, after)
	}
	if again, err := service.pruneSupersededAssessments(ctx); err != nil || again != 0 {
		t.Fatalf("second prune = %d, %v; want nothing left", again, err)
	}

	// A provider-unavailable newest refresh keeps the newest available refresh whole.
	provider.setState(ProviderUnavailable)
	unavailable, err := service.Refresh(ctx)
	if err != nil || unavailable.ProviderState != ProviderUnavailable {
		t.Fatalf("unavailable Refresh() = %#v, %v", unavailable, err)
	}
	if got := advisoryAssessmentTokens(ctx, t, harness, refreshIDs[2]); !reflect.DeepEqual(got, allTokens) {
		t.Errorf("newest available refresh holds %v behind an unavailable one, want all %v", got, allTokens)
	}
	if got := advisoryAssessmentTokens(ctx, t, harness, unavailable.ID); !reflect.DeepEqual(got, allTokens) {
		t.Errorf("newest (unavailable) refresh holds %v, want all %v", got, allTokens)
	}

	// The next available refresh supersedes both, and Refresh itself prunes.
	provider.setState(ProviderAvailable)
	latest, err := service.Refresh(ctx)
	if err != nil {
		t.Fatalf("available Refresh(): %v", err)
	}
	for id, want := range map[string][]string{
		refreshIDs[0]:  {"curl"},
		refreshIDs[1]:  {"curl"},
		refreshIDs[2]:  {"curl"},
		unavailable.ID: {},
		latest.ID:      allTokens,
	} {
		if got := advisoryAssessmentTokens(ctx, t, harness, id); !reflect.DeepEqual(got, want) {
			t.Errorf("after the next refresh, %s holds %v, want %v", id, got, want)
		}
	}
	final := snapshotAdvisoryStorage(ctx, t, harness, owner)
	if len(final.trend) != 4 || !reflect.DeepEqual(final.trend[:3], before.trend) {
		t.Errorf("trend after later refreshes = %#v, want the original three points first", final.trend)
	}
	var headers, findings int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM advisory_refreshes), (SELECT count(*) FROM advisory_findings)`).Scan(&headers, &findings); err != nil || headers != 5 || findings != 8 {
		t.Errorf("refresh headers = %d, findings = %d, %v; want 5 and 8", headers, findings, err)
	}
}

type recordingLogHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (*recordingLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (handler *recordingLogHandler) Handle(_ context.Context, record slog.Record) error {
	handler.mu.Lock()
	defer handler.mu.Unlock()
	handler.records = append(handler.records, record)
	return nil
}
func (handler *recordingLogHandler) WithAttrs([]slog.Attr) slog.Handler { return handler }
func (handler *recordingLogHandler) WithGroup(string) slog.Handler      { return handler }

func TestRefreshReceiptSurvivesPruneFailure(t *testing.T) {
	harness := startAdvisoryReadSchema(t)
	owner := seedAdvisoryReadSession(context.Background(), t, harness)
	seedAdvisoryFleet(context.Background(), t, harness, owner.UserID, 1, 4)
	handler := &recordingLogHandler{}
	previous := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(previous) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Cancel the caller's context as the prune's first statement starts, so the
	// prune context derived from it is already cancelled.
	trace := &advisoryStatementTrace{cancelOn: "WITH retained AS", cancel: cancel}
	service := &Service{pool: tracedAdvisoryPool(ctx, t, harness, trace), mapper: NewCuratedMapper(), provider: &fleetProvider{state: ProviderAvailable}}
	receipt, err := service.Refresh(ctx)
	if err != nil || receipt.ID == "" || receipt.ProviderState != ProviderAvailable || receipt.FindingCount != 2 {
		t.Fatalf("Refresh() with a failing prune = %#v, %v", receipt, err)
	}
	if ctx.Err() == nil {
		t.Fatal("the prune statement never started: the cancelled context was not exercised")
	}
	var committed int
	if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM advisory_refreshes WHERE id=$1`, receipt.ID).Scan(&committed); err != nil || committed != 1 {
		t.Fatalf("committed refresh rows = %d, %v", committed, err)
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	var warnings int
	for _, record := range handler.records {
		if record.Level != slog.LevelWarn || record.Message != "advisory assessment prune failed" {
			continue
		}
		warnings++
		if record.NumAttrs() != 0 {
			t.Errorf("prune warning carries attributes, want a fixed message only")
		}
	}
	if warnings != 1 {
		t.Errorf("prune warnings = %d, want 1", warnings)
	}
}

func startAdvisoryReadSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedAdvisoryReadSession(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	tokenDigest := sha256.Sum256([]byte("token"))
	csrfDigest := sha256.Sum256([]byte("csrf"))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedAdvisoryReadObservation(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID, name, version string) (string, string) {
	t.Helper()
	deviceID, observationID := uuid.NewString(), uuid.NewString()
	evidence := "sha256:" + uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, deviceID, name, approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, deviceID, evidence); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test',$3,$4,true,'baseline')`, deviceID, observationID, "hash-"+deviceID, evidence); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES ($1,$2,$2,clock_timestamp(),$3,'[]'::jsonb,clock_timestamp())`, deviceID, observationID, "hash-"+deviceID); err != nil {
		t.Fatalf("seed inventory head: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula','homebrew/core','curl',$2,clock_timestamp(),jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version',$3::text))))`, deviceID, observationID, version); err != nil {
		t.Fatalf("seed current package: %v", err)
	}
	return deviceID, observationID
}
