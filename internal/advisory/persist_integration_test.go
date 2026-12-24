package advisory

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Fixtures with explicit provider answers start at the publication boundary.
func (service *Service) persist(ctx context.Context, packages []currentPackage, inventoryAsOf time.Time, result ProviderResult) (RefreshReceipt, error) {
	snapshot, err := service.refreshSnapshot(ctx)
	if err != nil {
		return RefreshReceipt{}, err
	}
	return service.publishOnce(ctx, refreshSample{snapshot, packages, inventoryAsOf, result})
}

func (service *Service) persistAndPrune(ctx context.Context, packages []currentPackage, inventoryAsOf time.Time, result ProviderResult) (RefreshReceipt, error) {
	snapshot, err := service.refreshSnapshot(ctx)
	if err != nil {
		return RefreshReceipt{}, err
	}
	return service.publishAndPrune(ctx, refreshSample{snapshot, packages, inventoryAsOf, result})
}

// advisoryStatementTrace records the statements a pool sends, at the driver
// boundary, and can cancel a caller's context when a chosen statement starts.
type advisoryStatementTrace struct {
	mu                  sync.Mutex
	assessmentInserts   int
	findingInserts      int
	assessmentDeadlines []time.Time
	cancelOn            string
	cancel              context.CancelFunc
}

func (trace *advisoryStatementTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	sql := strings.TrimSpace(data.SQL)
	switch {
	case strings.HasPrefix(sql, "INSERT INTO advisory_package_assessments"):
		trace.assessmentInserts++
		if deadline, ok := ctx.Deadline(); ok {
			trace.assessmentDeadlines = append(trace.assessmentDeadlines, deadline)
		}
	case strings.HasPrefix(sql, "INSERT INTO advisory_findings"):
		trace.findingInserts++
	}
	if trace.cancelOn != "" && trace.cancel != nil && strings.Contains(sql, trace.cancelOn) {
		trace.cancel()
	}
	return ctx
}

func (*advisoryStatementTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (trace *advisoryStatementTrace) reset() {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.assessmentInserts, trace.findingInserts, trace.assessmentDeadlines = 0, 0, nil
}

func (trace *advisoryStatementTrace) counts() (assessments, findings int, deadlines []time.Time) {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return trace.assessmentInserts, trace.findingInserts, append([]time.Time(nil), trace.assessmentDeadlines...)
}

// tracedAdvisoryPool copies the harness application pool with a statement tracer.
func tracedAdvisoryPool(ctx context.Context, t *testing.T, harness *testdb.Harness, trace pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("traced pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// seedAdvisoryFleet adds devices that each hold curl (finding-bearing under
// fleetProvider), a mapped formula, a mapped cask and fillers unmapped formulae.
func seedAdvisoryFleet(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, devices, fillers int) []string {
	t.Helper()
	ids := make([]string, 0, devices)
	for index := 0; index < devices; index++ {
		deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, ownerID, "fleet-"+uuid.NewString(), "8.10.1")
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
SELECT $1::uuid,'formula','homebrew/core','sqlite',$2::uuid,clock_timestamp(),jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version','3.46.0')))
UNION ALL SELECT $1::uuid,'cask','homebrew/cask','firefox',$2::uuid,clock_timestamp(),jsonb_build_object('installedVersion','130.0')`, deviceID, observationID); err != nil {
			t.Fatalf("seed mapped packages: %v", err)
		}
		ids = append(ids, deviceID)
	}
	addAdvisoryFillers(ctx, t, harness, ids, 0, fillers)
	return ids
}

// addAdvisoryFillers adds unmapped formulae filler-<from+1>..filler-<to> to each device.
func addAdvisoryFillers(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceIDs []string, from, to int) {
	t.Helper()
	for _, deviceID := range deviceIDs {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
SELECT $1::uuid,'formula','homebrew/core','filler-'||g,head.observation_id,clock_timestamp(),jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version','1.0')))
FROM generate_series($2::int,$3::int) AS g, device_homebrew_inventory_heads AS head WHERE head.device_id=$1::uuid`, deviceID, from+1, to); err != nil {
			t.Fatalf("seed filler packages: %v", err)
		}
	}
}

// fleetProvider answers every query with the same state. When available it
// reports two advisories for curl 8.10.1: one with every optional column set
// and one with none.
type fleetProvider struct {
	mu          sync.Mutex
	state       ProviderState
	deadline    time.Time
	hasDeadline bool
	last        ProviderResult
}

func (provider *fleetProvider) result() ProviderResult {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	result := ProviderResult{Provider: "osv", State: provider.state}
	if provider.state != ProviderAvailable {
		return result
	}
	identity := NewCuratedMapper().Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"}).Identity
	score, percentile, exploited := 0.25, 0.5, true
	asOf := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	result.Findings = []Finding{
		{AdvisoryID: "OSV-A", Severity: "HIGH", AffectedRange: `[{"type":"SEMVER"}]`, FixedVersion: "8.10.2", Source: "osv.dev", Identity: identity, MappingConfidence: ConfidenceCurated, EPSSScore: &score, EPSSPercentile: &percentile, KnownExploited: &exploited, ExploitationAsOf: &asOf},
		{AdvisoryID: "OSV-B", Severity: "MEDIUM", AffectedRange: "[]", Source: "osv.dev", Identity: identity, MappingConfidence: ConfidenceCurated},
	}
	return result
}

func (provider *fleetProvider) Query(ctx context.Context, _ []MappedPackage) (ProviderResult, error) {
	result := provider.result()
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.deadline, provider.hasDeadline = ctx.Deadline()
	provider.last = result
	return result, nil
}

func (provider *fleetProvider) setState(state ProviderState) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.state = state
}

// fleetPackages loads the current packages and maps them as Refresh does.
func fleetPackages(ctx context.Context, t *testing.T, service *Service) ([]currentPackage, time.Time) {
	t.Helper()
	packages, inventoryAsOf, err := service.currentPackages(ctx)
	if err != nil {
		t.Fatalf("currentPackages: %v", err)
	}
	for index := range packages {
		packages[index].mapping = service.mapper.Map(HomebrewPackage{Kind: packages[index].kind, Tap: packages[index].tap, Token: packages[index].token, Version: packages[index].version})
	}
	return packages, inventoryAsOf
}

func TestAdvisoryRefreshKeepsAllFourAssessmentStatesWithOSVAliases(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	seedAdvisoryFleet(ctx, t, harness, owner.UserID, 1, 1)
	client := &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, ""
		switch request.URL.Path {
		case "/v1/querybatch":
			var batch struct {
				Queries []struct {
					Package struct{ Name string }
				}
			}
			if err := json.NewDecoder(request.Body).Decode(&batch); err != nil {
				return nil, err
			}
			results := make([]string, len(batch.Queries))
			for i, query := range batch.Queries {
				results[i] = `{}`
				if query.Package.Name == "curl" {
					results[i] = `{"vulns":[{"id":"OSV-SYNTH-B"},{"id":"CVE-2099-0001"}]}`
				}
			}
			body = `{"results":[` + strings.Join(results, ",") + `]}`
		case "/v1/vulns/CVE-2099-0001":
			body = `{"id":"CVE-2099-0001","aliases":["OSV-SYNTH-B"],"affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl"}}]}`
		case "/v1/vulns/OSV-SYNTH-B":
			body = `{"id":"OSV-SYNTH-B","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"curl"}}]}`
		case "/rest/json/cves/2.0":
			status = http.StatusServiceUnavailable
		default:
			t.Fatalf("unexpected path %q", request.URL.Path)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	osv, err := NewOSVProvider(client, "https://osv.example.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	nvd, err := NewNVDProvider(client, "https://nvd.example.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewRoutedProvider(map[string]Provider{"OSS-Fuzz": osv, "CPE": nvd})
	if err != nil {
		t.Fatal(err)
	}
	pool := harness.ApplicationPool()
	receipt, err := (&Service{pool: pool, mapper: NewCuratedMapper(), provider: provider}).Refresh(ctx)
	if err != nil || receipt.FindingCount != 1 || receipt.ProviderState != ProviderUnavailable {
		t.Fatalf("Refresh() = %#v, %v; want one deduplicated finding and partial provider failure", receipt, err)
	}
	var correctStates int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM advisory_package_assessments WHERE refresh_id=$1 AND
		(token, assessment_state) IN (('curl','findings'), ('sqlite','zero-findings'), ('firefox','provider-unavailable'), ('filler-1','unmapped'))`, receipt.ID).Scan(&correctStates); err != nil || correctStates != 4 {
		t.Fatalf("correct persisted assessments = %d, %v; want four", correctStates, err)
	}
	overview, err := NewReadService(pool, 10).Overview(ctx, owner)
	want := AssessmentStates{Unmapped: 1, ProviderUnavailable: 1, ZeroFindings: 1, Findings: 1}
	if err != nil || overview.States != want || len(overview.Findings) != 1 || overview.Findings[0].AdvisoryID != "CVE-2099-0001" {
		t.Fatalf("Overview() = %#v, %v; want states %#v and canonical OSV finding", overview, err, want)
	}
}

func TestRefreshWritesAssessmentsInBoundedStatements(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	// 40 devices with 30 current packages each: curl, sqlite, firefox and 27 fillers.
	deviceIDs := seedAdvisoryFleet(ctx, t, harness, owner.UserID, 40, 27)
	trace := &advisoryStatementTrace{}
	provider := &fleetProvider{state: ProviderAvailable}
	service := &Service{pool: tracedAdvisoryPool(ctx, t, harness, trace), mapper: NewCuratedMapper(), provider: provider}

	for _, phase := range []struct {
		name           string
		rows           int
		wantStatements int
	}{
		{name: "1200 rows fit one statement", rows: 40 * 30, wantStatements: 1},
		// 140 packages per device is 5,600 rows: the second 5,000 row chunk.
		{name: "5600 rows take two statements", rows: 40 * 140, wantStatements: 2},
	} {
		if phase.rows > 1200 {
			addAdvisoryFillers(ctx, t, harness, deviceIDs, 27, 137)
		}
		trace.reset()
		start := time.Now()
		receipt, err := service.Refresh(ctx)
		if err != nil {
			t.Fatalf("%s: Refresh: %v", phase.name, err)
		}
		assessments, findings, deadlines := trace.counts()
		if assessments != phase.wantStatements || findings != 1 {
			t.Errorf("%s: assessment insert statements = %d (want %d), finding insert statements = %d (want 1)", phase.name, assessments, phase.wantStatements, findings)
		}
		var stored int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM advisory_package_assessments WHERE refresh_id=$1`, receipt.ID).Scan(&stored); err != nil || stored != phase.rows {
			t.Fatalf("%s: stored assessment rows = %d, %v; want %d", phase.name, stored, err, phase.rows)
		}
		// 2 findings for curl on each of the 40 devices; firefox, sqlite and
		// the fillers are unmapped or clean. The cask is mapped but clean.
		if receipt.AssessedCount != phase.rows || receipt.FindingCount != 80 {
			t.Errorf("%s: receipt = %#v", phase.name, receipt)
		}
		// AC3: the provider phase keeps its two minute budget; persistence gets
		// its own ten minute one, derived from the caller's context.
		finish := time.Now()
		provider.mu.Lock()
		providerDeadline, providerHasDeadline := provider.deadline, provider.hasDeadline
		provider.mu.Unlock()
		// Each deadline is its context's creation time plus its budget, and a
		// context is created between start and finish.
		if !providerHasDeadline || providerDeadline.Before(start.Add(advisoryRefreshTimeout)) || providerDeadline.After(finish.Add(advisoryRefreshTimeout)) {
			t.Errorf("%s: provider deadline is not the two minute refresh budget (%v after start, %v before finish)", phase.name, providerDeadline.Sub(start), finish.Sub(providerDeadline))
		}
		if len(deadlines) == 0 {
			t.Fatalf("%s: no assessment insert carried a deadline", phase.name)
		}
		if deadlines[0].Before(start.Add(advisoryPersistTimeout)) || deadlines[0].After(finish.Add(advisoryPersistTimeout)) {
			t.Errorf("%s: persist deadline is not the ten minute persist budget (%v after start)", phase.name, deadlines[0].Sub(start))
		}
		assertRefreshMatchesPerRowPath(ctx, t, harness, service, provider, receipt.ID)
	}
	if advisoryPersistTimeout != 10*time.Minute || advisoryRefreshTimeout != 2*time.Minute {
		t.Fatalf("deadlines = persist %v refresh %v, want 10m and 2m", advisoryPersistTimeout, advisoryRefreshTimeout)
	}
}

// assertRefreshMatchesPerRowPath replays the per-row statements the service
// used before batching, for the same packages and provider result, into a
// scratch refresh and requires the two to hold identical rows column for column.
func assertRefreshMatchesPerRowPath(ctx context.Context, t *testing.T, harness *testdb.Harness, service *Service, provider *fleetProvider, refreshID string) {
	t.Helper()
	packages, inventoryAsOf := fleetPackages(ctx, t, service)
	provider.mu.Lock()
	result := provider.last
	provider.mu.Unlock()
	reference := uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',$2,clock_timestamp(),clock_timestamp())`, reference, inventoryAsOf); err != nil {
		t.Fatalf("reference refresh: %v", err)
	}
	findings := findingsByIdentity(result.Findings)
	for _, pkg := range packages {
		state := assessmentState(pkg.mapping, providerStateForMapping(pkg.mapping, result), findings)
		referenceInsertAssessment(ctx, t, pool, reference, pkg, state)
		if state != "findings" {
			continue
		}
		for _, finding := range findings[pkg.mapping.Identity] {
			referenceInsertFinding(ctx, t, pool, reference, pkg, finding)
		}
	}
	for _, table := range []struct{ name, columns string }{
		{"advisory_package_assessments", "device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version"},
		{"advisory_findings", "device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, fixed_version, source, mapping_confidence, epss_score, epss_percentile, known_exploited, exploitation_as_of"},
	} {
		var total, onlyBatched, onlyReference int
		query := "SELECT (SELECT count(*) FROM " + table.name + " WHERE refresh_id=$1), " +
			"(SELECT count(*) FROM (SELECT " + table.columns + " FROM " + table.name + " WHERE refresh_id=$1 EXCEPT ALL SELECT " + table.columns + " FROM " + table.name + " WHERE refresh_id=$2) AS d), " +
			"(SELECT count(*) FROM (SELECT " + table.columns + " FROM " + table.name + " WHERE refresh_id=$2 EXCEPT ALL SELECT " + table.columns + " FROM " + table.name + " WHERE refresh_id=$1) AS d)"
		if err := pool.QueryRow(ctx, query, refreshID, reference).Scan(&total, &onlyBatched, &onlyReference); err != nil {
			t.Fatalf("compare %s: %v", table.name, err)
		}
		if total == 0 || onlyBatched != 0 || onlyReference != 0 {
			t.Errorf("%s: batched rows %d, only in batched %d, only in per-row %d", table.name, total, onlyBatched, onlyReference)
		}
	}
	if _, err := pool.Exec(ctx, `DELETE FROM advisory_refreshes WHERE id=$1`, reference); err != nil {
		t.Fatalf("drop reference refresh: %v", err)
	}
}

func referenceInsertAssessment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, refreshID uuid.UUID, pkg currentPackage, state string) {
	t.Helper()
	var err error
	if pkg.mapping.Status != MappingMapped {
		_, err = pool.Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, refreshID, pkg.deviceID, pkg.observationID, pkg.kind, pkg.tap, pkg.token, pkg.version, state)
	} else {
		_, err = pool.Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`, refreshID, pkg.deviceID, pkg.observationID, pkg.kind, pkg.tap, pkg.token, pkg.version, state, pkg.mapping.Identity.Ecosystem, pkg.mapping.Identity.Name, pkg.mapping.Confidence, pkg.mapping.Provenance, pkg.mapping.CatalogueVersion)
	}
	if err != nil {
		t.Fatalf("reference assessment: %v", err)
	}
}

func referenceInsertFinding(ctx context.Context, t *testing.T, pool *pgxpool.Pool, refreshID uuid.UUID, pkg currentPackage, finding Finding) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, fixed_version, source, mapping_confidence, epss_score, epss_percentile, known_exploited, exploitation_as_of) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), $12, $13, $14, $15, $16, $17)`, refreshID, pkg.deviceID, pkg.observationID, pkg.kind, pkg.tap, pkg.token, pkg.version, finding.AdvisoryID, finding.Severity, json.RawMessage(finding.AffectedRange), finding.FixedVersion, finding.Source, finding.MappingConfidence, finding.EPSSScore, finding.EPSSPercentile, finding.KnownExploited, finding.ExploitationAsOf); err != nil {
		t.Fatalf("reference finding: %v", err)
	}
}
