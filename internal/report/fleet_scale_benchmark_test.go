package report

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

// fleetScaleRefreshes is how many retained refreshes have the open findings.
const fleetScaleRefreshes = 10

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}
func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type benchmarkReportSession struct{}

func (benchmarkReportSession) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{Scope: authz.GeneralSession}, nil
}

// discardResponse counts a response without keeping it.
type discardResponse struct {
	header http.Header
	status int
	bytes  int64
}

func (response *discardResponse) Header() http.Header { return response.header }
func (response *discardResponse) WriteHeader(status int) {
	response.status = status
}
func (response *discardResponse) Write(value []byte) (int, error) {
	response.bytes += int64(len(value))
	return len(value), nil
}

// BenchmarkFleetReports measures the fleet reports at 5,000 Macs with 100
// packages each (BREWMDM_REPORT_DEVICES sets another number): the time, the
// highest live heap above the start, and the statements of one request.
func BenchmarkFleetReports(b *testing.B) {
	devices := 5000
	if value, err := strconv.Atoi(os.Getenv("BREWMDM_REPORT_DEVICES")); err == nil {
		devices = value
	}
	ctx := b.Context()
	source, err := dbschema.Source()
	if err != nil {
		b.Fatal(err)
	}
	harness := testdb.StartWithSchema(b, source)
	at := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	seedFleetScale(ctx, b, harness, devices, at)
	counter := &statementCounter{}
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(pool.Close)
	generator, err := NewPostgreSQLGenerator(pool, int(reportlimits.ReportV1MaximumRowsPerReport)) // #nosec G115 -- a small protocol bound.
	if err != nil {
		b.Fatal(err)
	}
	limits := Limits{MaximumWindowSeconds: reportlimits.ReportV1MaximumWindowSeconds, DefaultWindowSeconds: 1, MaximumRowsPerReport: reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes: reportlimits.ReportV1MaximumExportBytes, ScheduleCadenceMinimumSeconds: 1, DefaultScheduleCadenceSeconds: 1, MaximumRecipientsPerSchedule: 1}
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPConfig{Sessions: benchmarkReportSession{}, Generator: generator, Limits: limits, ExpectedOrigin: "https://console.test",
		GeneratedAt: func(*http.Request) (time.Time, error) { return at, nil }}); err != nil {
		b.Fatal(err)
	}
	unbounded, err := NewPostgreSQLGenerator(pool, 1<<30)
	if err != nil {
		b.Fatal(err)
	}
	window := Window{Start: at.Add(-20 * day), End: at}
	measure := func(b *testing.B, run func(*testing.B)) {
		b.Helper()
		var peak uint64
		counter.count.Store(0)
		for b.Loop() {
			runtime.GC()
			var start runtime.MemStats
			runtime.ReadMemStats(&start)
			stop, stopped := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(stopped)
				for {
					var now runtime.MemStats
					runtime.ReadMemStats(&now)
					if now.HeapAlloc > start.HeapAlloc {
						peak = max(peak, now.HeapAlloc-start.HeapAlloc)
					}
					select {
					case <-stop:
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
			}()
			run(b)
			close(stop)
			<-stopped
		}
		b.ReportMetric(float64(peak)/(1<<20), "peak-MiB")
		b.ReportMetric(float64(counter.count.Load())/float64(b.N), "statements")
	}
	for _, kind := range []Type{PolicyViolations, PatchCompliance, EndpointUpdateVariants} {
		b.Run(string(kind)+"/document", func(b *testing.B) {
			measure(b, func(b *testing.B) {
				document, err := unbounded.Generate(ctx, Inputs{Type: kind, Window: window, GeneratedAt: at})
				if err != nil {
					b.Fatal(err)
				}
				b.ReportMetric(float64(len(document.Rows)), "rows")
			})
		})
		for _, format := range []string{"json", "csv"} {
			b.Run(string(kind)+"/"+format, func(b *testing.B) {
				query := url.Values{"start": {window.Start.Format(time.RFC3339Nano)}, "end": {window.End.Format(time.RFC3339Nano)}, "format": {format}}
				measure(b, func(b *testing.B) {
					response := &discardResponse{header: http.Header{}, status: http.StatusOK}
					router.ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/reports/"+string(kind)+"?"+query.Encode(), nil))
					b.ReportMetric(float64(response.status), "HTTP-status")
					b.ReportMetric(float64(response.bytes)/(1<<20), "body-MiB")
				})
			})
		}
	}
}

func seedFleetDevices(exec func(string, ...any), owner uuid.UUID, devices int, at time.Time) {
	exec(`INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at) VALUES (true, 1, 30, 1, 1, 1, $1)`, at)
	exec(`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner, at.Add(-90*day))
	exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix)
 SELECT md5('fleet-mac-' || n)::uuid, 'fleet-mac-' || n, CASE WHEN n % 10 = 0 THEN 'test' ELSE 'production' END, 'active', $2::timestamptz, $1, 'macos', '/opt/homebrew' FROM generate_series(1, $3::int) n`, owner, at.Add(-90*day), devices)
}

// seedFleetScale gives every Mac 100 of 400 packages: 20 outdated, 40 not
// allowed, and some required ones missing. Each has 20 open findings, half of
// them past their deadline, and five resolved in the window.
func seedFleetScale(ctx context.Context, tb testing.TB, harness *testdb.Harness, devices int, at time.Time) {
	tb.Helper()
	db := harness.MigrationPool()
	owner := uuid.New()
	exec := func(statement string, arguments ...any) {
		tb.Helper()
		if _, err := db.Exec(ctx, statement, arguments...); err != nil {
			tb.Fatalf("seed %.120s: %v", statement, err)
		}
	}
	seedFleetDevices(exec, owner, devices, at)
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) SELECT id, sha256(id::text::bytea), 'gzip', 1, $1 FROM managed_endpoints`, at.Add(-day))
	exec(`INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
 SELECT id, md5('observation-' || id)::uuid, $1, $1, $1, $1, 'test', 'test', id::text, sha256(id::text::bytea), true, 'baseline' FROM managed_endpoints`, at.Add(-day))
	exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts)
 SELECT o.device_id, CASE WHEN p % 4 = 0 THEN 'cask' ELSE 'formula' END, CASE WHEN p % 4 = 0 THEN 'homebrew/cask' ELSE 'homebrew/core' END, 'package-' || lpad(p::text, 3, '0'), o.observation_id, $1::timestamptz,
 jsonb_build_object('installed', jsonb_build_array(jsonb_build_object('version', '1.0')), 'installedVersion', '1.0', 'linkedVersion', '1.0', 'outdated', k % 5 = 0, 'currentVersion', CASE WHEN k % 5 = 0 THEN '1.' || (p % 3 + 1) ELSE '1.0' END)
 FROM (SELECT device_id, observation_id, row_number() OVER (ORDER BY device_id) AS d FROM homebrew_inventory_observations) o
 CROSS JOIN generate_series(0, 99) k CROSS JOIN LATERAL (SELECT (o.d * 7 + k * 4 + k % 4) % 400 AS p) pick
 ON CONFLICT DO NOTHING`, at.Add(-60*day))
	// Each Mac's outdated packages changed once: the change is the first time
	// that the newer version was reported.
	exec(`WITH earlier AS (INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
 SELECT id, md5('earlier-' || id)::uuid, $1, $1, $1, $1, 'test', 'test', 'earlier-' || id, sha256(id::text::bytea), true, 'advanced-changed' FROM managed_endpoints)
 INSERT INTO device_homebrew_inventory_package_changes (device_id, after_observation_id, kind, tap_key, token, change_kind, after_facts)
 SELECT device_id, md5('earlier-' || device_id)::uuid, kind, tap_key, token, 'added', facts FROM device_homebrew_inventory_current_packages WHERE (facts->>'outdated')::boolean`, at.Add(-9*day))
	for group := range 20 {
		id := uuid.NewSHA1(uuid.Nil, fmt.Appendf(nil, "group-%d", group))
		exec(`WITH device_group AS (INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1::uuid, 'Group ' || $2::int, 1, $3::uuid, $4::timestamptz, $4::timestamptz)),
 revision AS (INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1::uuid, 1, 'Group ' || $2::int, decode(repeat('00', 32), 'hex'), $3::uuid, $4::timestamptz))
 INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id) SELECT $1::uuid, 1, md5('fleet-mac-' || n)::uuid FROM generate_series(1, $5::int) n WHERE n % 4 = $2::int % 4`, id, group, owner, at.Add(-60*day), devices)
	}
	refresh := func(index int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", index+1) }
	last := fleetScaleRefreshes - 1
	for index := range fleetScaleRefreshes {
		completed := at.Add(-25*day + time.Duration(index)*23*day/time.Duration(last))
		exec(`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, refresh(index), completed)
	}
	exec(`CREATE TABLE scale_finding AS SELECT device_id, observation_id, kind, tap_key, token, n, n > 20 AS resolved,
 CASE n % 4 WHEN 0 THEN 'critical' WHEN 1 THEN 'high' WHEN 2 THEN 'medium' ELSE 'low' END AS severity, 'OSV-' || token AS advisory_id
 FROM (SELECT *, row_number() OVER (PARTITION BY device_id ORDER BY token) AS n FROM device_homebrew_inventory_current_packages) ranked WHERE n <= 25`)
	assess := `INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version)
 SELECT $1::uuid, device_id, observation_id, kind, tap_key, token, CASE WHEN resolved AND $2 THEN '1.0' ELSE '0.9' END, CASE WHEN resolved AND $2 THEN 'zero-findings' ELSE 'findings' END, 'OSS-Fuzz', token, 'curated', 'test', '1' FROM scale_finding`
	finding := `INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, source, mapping_confidence)
 SELECT $1::uuid, device_id, observation_id, kind, tap_key, token, '0.9', advisory_id, upper(severity), '[]'::jsonb, 'osv.dev', 'curated' FROM scale_finding WHERE NOT ($2 AND resolved)`
	transition := `INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, resolution_reason, installed_versions, occurred_at, severity, first_detection_known)
 SELECT $1::uuid, device_id, kind, tap_key, token, advisory_id, $2, CASE WHEN $2 = 'resolved' THEN CASE WHEN n % 2 = 0 THEN 'uninstalled' ELSE 'no_longer_reported' END END, CASE WHEN $2 = 'resolved' THEN '["1.0"]' ELSE '["0.9"]' END::jsonb, $3::timestamptz + n * interval '1 second', severity, $2 = 'detected' FROM scale_finding WHERE $2 = 'detected' OR resolved`
	for index := range fleetScaleRefreshes {
		exec(assess, refresh(index), index == last)
		exec(finding, refresh(index), index == last)
	}
	exec(transition, refresh(0), "detected", at.Add(-25*day))
	exec(transition, refresh(last), "resolved", at.Add(-2*day))
	exec(`DROP TABLE scale_finding`)

	section := func(tap string, wanted func(int) bool) protocol.EffectivePolicySectionV2 {
		value := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist}
		for p := range 400 {
			if !wanted(p) || p%5 < 2 {
				continue
			}
			value.Allowed = append(value.Allowed, fmt.Sprintf("%s/package-%03d", tap, p))
			if p%40 == 7 || p%40 == 8 {
				value.Required = append(value.Required, fmt.Sprintf("%s/package-%03d", tap, p))
			}
		}
		return value
	}
	insertPolicy(ctx, tb, db, owner, at, protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae: section("homebrew/homebrew-core", func(p int) bool { return p%4 != 0 }),
		Casks:    section("homebrew/homebrew-cask", func(p int) bool { return p%4 == 0 })})
	exec(`ANALYZE`)
}

func insertPolicy(ctx context.Context, tb testing.TB, db *pgxpool.Pool, owner uuid.UUID, at time.Time, payload protocol.EffectivePolicyPayloadV2) {
	tb.Helper()
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		tb.Fatal(err)
	}
	var instance uuid.UUID
	if err := db.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		tb.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at) VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', $7)`, instance, make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16), at); err != nil {
		tb.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if _, err := db.Exec(ctx, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest) VALUES ($1, 1, $2, $3, 1, $4, $5)`, uuid.New(), owner, at, canonical, digest[:]); err != nil {
		tb.Fatal(err)
	}
}
