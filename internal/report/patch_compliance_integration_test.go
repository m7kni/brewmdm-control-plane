package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const day = 24 * time.Hour

type patchFixture struct {
	owner                              uuid.UUID
	reporting, stale, grouped, revoked uuid.UUID
	observations                       map[uuid.UUID]uuid.UUID
	generatedAt                        time.Time
}

// seedPatchComplianceState builds one fleet with every population the report
// distinguishes, relative to generatedAt:
//
//   - reporting: curl critical detected 20 days ago, still open (overdue by 5
//     days against the 15-day default); jq high detected 10 days ago and fixed
//     4 days ago at a new version; openssl open with a legacy (ungraded)
//     transition and a current LOW assessment; an older jq fix outside the
//     window; curl is outdated with 8.5 first observed 6 days ago.
//   - stale: stopped reporting 30 days ago with curl critical open 18 days.
//   - grouped (in group "Design"): jq high resolved with the same version
//     still installed (not a fix), wget removed, git fixed after one day.
//   - revoked: an open critical finding that must not count.
func seedPatchComplianceState(ctx context.Context, t *testing.T, harness *testdb.Harness) patchFixture {
	t.Helper()
	db := harness.ApplicationPool()
	g := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	fixture := patchFixture{owner: uuid.New(), reporting: uuid.New(), stale: uuid.New(), grouped: uuid.New(), revoked: uuid.New(), observations: map[uuid.UUID]uuid.UUID{}, generatedAt: g}
	exec := func(statement string, arguments ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, statement, arguments...); err != nil {
			t.Fatalf("seed %q: %v", statement, err)
		}
	}
	exec(`INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at) VALUES (true, 1, 30, 1, 1, 1, $1)`, g)
	exec(`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, fixture.owner, g.Add(-90*day))
	for name, device := range map[string]uuid.UUID{"reporting-mac": fixture.reporting, "stale-mac": fixture.stale, "grouped-mac": fixture.grouped} {
		exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', $3, $4, 'macos', '/opt/homebrew')`, device, name, g.Add(-90*day), fixture.owner)
	}
	exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, revoked_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'revoked-mac', 'test', 'revoked', $2, $3, $4, 'macos', '/opt/homebrew')`, fixture.revoked, g.Add(-90*day), g.Add(-day), fixture.owner)
	fixture.observations[fixture.reporting] = seedPatchObservation(ctx, t, db, fixture.reporting, g.Add(-day))
	fixture.observations[fixture.stale] = seedPatchObservation(ctx, t, db, fixture.stale, g.Add(-30*day))
	fixture.observations[fixture.grouped] = seedPatchObservation(ctx, t, db, fixture.grouped, g.Add(-2*day))
	fixture.observations[fixture.revoked] = seedPatchObservation(ctx, t, db, fixture.revoked, g.Add(-day))
	pkg := func(device uuid.UUID, token string, facts string) {
		exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, 'formula', 'homebrew/core', $2, $3, $4, $5::jsonb)`, device, token, fixture.observations[device], g.Add(-60*day), facts)
	}
	pkg(fixture.reporting, "curl", `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.5"}`)
	pkg(fixture.reporting, "jq", `{"installed":[{"version":"1.7"}],"outdated":false,"currentVersion":"1.7"}`)
	pkg(fixture.reporting, "openssl", `{"installed":[{"version":"3.0"}],"outdated":false,"currentVersion":"3.0"}`)
	pkg(fixture.stale, "curl", `{"installed":[{"version":"8.0"}],"outdated":false,"currentVersion":"8.0"}`)
	pkg(fixture.grouped, "jq", `{"installed":[{"version":"1.6"}],"outdated":false,"currentVersion":"1.6"}`)
	pkg(fixture.grouped, "git", `{"installed":[{"version":"2.1"}],"outdated":false,"currentVersion":"2.1"}`)
	// The newer curl first appeared in an earlier observation of another Mac.
	earlier := seedPatchObservation(ctx, t, db, fixture.grouped, g.Add(-6*day))
	exec(`INSERT INTO device_homebrew_inventory_package_changes (device_id, after_observation_id, kind, tap_key, token, change_kind, before_observation_id, before_facts, after_facts) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', 'removed', $3, '{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.5"}'::jsonb, NULL)`, fixture.grouped, earlier, fixture.observations[fixture.grouped])
	exec(`INSERT INTO device_homebrew_inventory_package_changes (device_id, after_observation_id, kind, tap_key, token, change_kind, before_observation_id, before_facts, after_facts) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl8', 'added', NULL, NULL, '{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.5"}'::jsonb)`, fixture.grouped, earlier)
	exec(`INSERT INTO device_homebrew_inventory_package_changes (device_id, after_observation_id, kind, tap_key, token, change_kind, before_observation_id, before_facts, after_facts) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', 'added', NULL, NULL, '{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.5"}'::jsonb)`, fixture.stale, seedPatchObservation(ctx, t, db, fixture.stale, g.Add(-31*day+time.Hour)))

	refresh := func(at time.Time) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, id, at)
		return id
	}
	transition := func(device uuid.UUID, token, advisory, kind, reason, versions string, severity any, at time.Time) {
		exec(`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, resolution_reason, installed_versions, occurred_at, severity, first_detection_known) VALUES ($1, $2, 'formula', 'homebrew/core', $3, $4, $5, NULLIF($6, ''), $7::jsonb, $8, $9, $5 = 'detected')`, refresh(at), device, token, advisory, kind, reason, versions, at, severity)
	}
	transition(fixture.reporting, "curl", "OSV-CURL", "detected", "", `["8.0"]`, "critical", g.Add(-20*day))
	transition(fixture.reporting, "jq", "OSV-JQ-OLD", "detected", "", `["1.5"]`, "high", g.Add(-40*day))
	transition(fixture.reporting, "jq", "OSV-JQ-OLD", "resolved", "no_longer_reported", `["1.6"]`, nil, g.Add(-35*day))
	transition(fixture.reporting, "jq", "OSV-JQ", "detected", "", `["1.6"]`, "high", g.Add(-10*day))
	transition(fixture.reporting, "jq", "OSV-JQ", "resolved", "no_longer_reported", `["1.7"]`, nil, g.Add(-4*day))
	transition(fixture.reporting, "openssl", "OSV-SSL", "detected", "", `["3.0"]`, nil, g.Add(-5*day))
	transition(fixture.stale, "curl", "OSV-CURL", "detected", "", `["8.0"]`, "critical", g.Add(-18*day))
	transition(fixture.grouped, "jq", "OSV-JQ", "detected", "", `["1.6"]`, "high", g.Add(-12*day))
	transition(fixture.grouped, "jq", "OSV-JQ", "resolved", "no_longer_reported", `["1.6"]`, nil, g.Add(-2*day))
	transition(fixture.grouped, "wget", "OSV-WGET", "detected", "", `["1.0"]`, "medium", g.Add(-15*day))
	transition(fixture.grouped, "wget", "OSV-WGET", "resolved", "uninstalled", `["1.0"]`, nil, g.Add(-day))
	transition(fixture.grouped, "git", "OSV-GIT", "detected", "", `["2.0"]`, "high", g.Add(-9*day))
	transition(fixture.grouped, "git", "OSV-GIT", "resolved", "no_longer_reported", `["2.1"]`, nil, g.Add(-8*day))
	transition(fixture.revoked, "curl", "OSV-CURL", "detected", "", `["8.0"]`, "critical", g.Add(-20*day))
	// What real refreshes leave behind each resolution: the last affected
	// assessment in the refresh before it, and the assessment of the installed
	// version in the resolving refresh itself.
	evidence := func(device uuid.UUID, token, advisory, affected, installed string, resolvedAt time.Time) {
		assess := func(refreshID uuid.UUID, version, state string) {
			exec(`INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version) VALUES ($1, $2, $3, 'formula', 'homebrew/core', $4, $5, $6, 'OSS-Fuzz', $4, 'curated', 'test', '1')`, refreshID, device, fixture.observations[device], token, version, state)
		}
		before := refresh(resolvedAt.Add(-time.Minute))
		assess(before, affected, "findings")
		exec(`INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, source, mapping_confidence) VALUES ($1, $2, $3, 'formula', 'homebrew/core', $4, $5, $6, 'HIGH', '[]'::jsonb, 'osv.dev', 'curated')`, before, device, fixture.observations[device], token, affected, advisory)
		var resolving uuid.UUID
		if err := db.QueryRow(ctx, `SELECT refresh_id FROM advisory_finding_transitions WHERE device_id = $1 AND token = $2 AND advisory_id = $3 AND transition_kind = 'resolved' AND occurred_at = $4`, device, token, advisory, resolvedAt).Scan(&resolving); err != nil {
			t.Fatal(err)
		}
		assess(resolving, installed, "zero-findings")
	}
	evidence(fixture.reporting, "jq", "OSV-JQ-OLD", "1.5", "1.6", g.Add(-35*day))
	evidence(fixture.reporting, "jq", "OSV-JQ", "1.6", "1.7", g.Add(-4*day))
	evidence(fixture.grouped, "jq", "OSV-JQ", "1.6", "1.6", g.Add(-2*day))
	evidence(fixture.grouped, "git", "OSV-GIT", "2.0", "2.1", g.Add(-8*day))
	// openssl's only grade is its current assessment.
	current := refresh(g.Add(-day))
	exec(`INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version) VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'openssl', '3.0', 'findings', 'OSS-Fuzz', 'openssl', 'curated', 'test', '1')`, current, fixture.reporting, fixture.observations[fixture.reporting])
	exec(`INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, source, mapping_confidence) VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'openssl', '3.0', 'OSV-SSL', 'LOW', '[]'::jsonb, 'osv.dev', 'curated')`, current, fixture.reporting, fixture.observations[fixture.reporting])

	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, 'Design', 1, $2, $3, $3)`, []any{group, fixture.owner, g.Add(-30 * day)}},
		{`INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, 'Design', $2, $3, $4)`, []any{group, make([]byte, 32), fixture.owner, g.Add(-30 * day)}},
		{`INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id) VALUES ($1, 1, $2)`, []any{group, fixture.grouped}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("seed group: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func seedPatchObservation(ctx context.Context, t *testing.T, db *pgxpool.Pool, device uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	observation := uuid.New()
	digest := sha256.Sum256([]byte(observation.String()))
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, device, digest[:], at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $3, $3, $3, 'test', 'test', $4, $5, true, 'baseline')`, device, observation, at, observation.String(), digest[:]); err != nil {
		t.Fatal(err)
	}
	return observation
}

func patchInput(fixture patchFixture) Inputs {
	return Inputs{Type: PatchCompliance, Window: Window{Start: fixture.generatedAt.Add(-20 * day), End: fixture.generatedAt}, GeneratedAt: fixture.generatedAt}
}

func onlyRow(t *testing.T, rows []Row, kind string, key string, value any) Row {
	t.Helper()
	var found []Row
	for _, candidate := range rows {
		if candidate["kind"] == kind && (key == "" || reflect.DeepEqual(candidate[key], value)) {
			found = append(found, candidate)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one %s row with %s=%v, found %d in %#v", kind, key, value, len(found), rows)
	}
	return found[0]
}

func wantFields(t *testing.T, row Row, pairs ...any) {
	t.Helper()
	for len(pairs) > 0 {
		key, want := pairs[0].(string), pairs[1]
		if !reflect.DeepEqual(row[key], want) {
			t.Errorf("%s row %s = %#v (%T), want %#v (%T)", row["kind"], key, row[key], row[key], want, want)
		}
		pairs = pairs[2:]
	}
}

func TestPatchComplianceReportCountsPopulationsTimeToPatchAndOverdueFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	document, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatalf("Generate(patch-compliance): %v", err)
	}
	rows := document.Rows
	if err := ValidateRows(rows); err != nil {
		t.Fatal(err)
	}

	wantFields(t, onlyRow(t, rows, "coverage", "", nil), "devices", int64(3), "devicesStoppedReporting", int64(1), "detectionClock", "advisory-refresh", "availabilityClock", "first-observed")

	// Time to patch counts only confirmed fixes inside the window: jq on the
	// reporting Mac (6 days) and git (1 day). The same-version jq resolution
	// and the older fix are not in the denominator.
	wantFields(t, onlyRow(t, rows, "severity", "severity", "high"), "deadlineDays", int64(30), "fixedFindings", int64(2), "insufficientEvidenceFindings", int64(1), "openFindings", int64(0),
		"timeToPatchDenominator", int64(2), "medianTimeToPatchSeconds", int64(day/time.Second), "p90TimeToPatchSeconds", int64(6*day/time.Second))
	wantFields(t, onlyRow(t, rows, "severity", "severity", "critical"), "deadlineDays", int64(15), "openFindings", int64(2), "overdueFindings", int64(2), "fixedFindings", int64(0),
		"timeToPatchDenominator", int64(0), "medianTimeToPatchSeconds", nil, "p90TimeToPatchSeconds", nil)
	wantFields(t, onlyRow(t, rows, "severity", "severity", "medium"), "deadlineDays", int64(90), "removedFindings", int64(1), "fixedFindings", int64(0))
	wantFields(t, onlyRow(t, rows, "severity", "severity", "low"), "deadlineDays", int64(180), "openFindings", int64(1), "overdueFindings", int64(0))
	wantFields(t, onlyRow(t, rows, "severity", "severity", "unrated"), "deadlineDays", nil, "openFindings", int64(0))
	wantFields(t, onlyRow(t, rows, "fleet", "", nil), "devices", int64(3), "openFindings", int64(3), "overdueFindings", int64(2), "fixedFindings", int64(2), "removedFindings", int64(1), "insufficientEvidenceFindings", int64(1),
		"timeToPatchDenominator", int64(2), "affectedDevices", int64(1), "overdueDevices", int64(2), "outdatedDevices", int64(1))

	wantFields(t, onlyRow(t, rows, "package", "package", "homebrew/core/curl"), "devices", int64(2), "affectedDevices", int64(1), "insufficientEvidenceDevices", int64(1), "overdueDevices", int64(2),
		"outdatedDevices", int64(1), "criticalDevices", int64(2), "newerVersions", []string{"8.5"}, "availabilityClock", "first-observed",
		"newerVersionFirstObservedAt", fixture.generatedAt.Add(-31*day+time.Hour).Format(time.RFC3339Nano), "daysSinceNewerVersion", int64(30))
	// A finding that closed with its vulnerable version still installed is
	// never a successful patch.
	wantFields(t, onlyRow(t, rows, "package", "package", "homebrew/core/jq"), "fixedDevices", int64(1), "insufficientEvidenceDevices", int64(1), "affectedDevices", int64(0), "newerVersions", []string{}, "daysSinceNewerVersion", nil)
	wantFields(t, onlyRow(t, rows, "package", "package", "homebrew/core/wget"), "removedDevices", int64(1), "fixedDevices", int64(0), "devices", int64(0))
	wantFields(t, onlyRow(t, rows, "package", "package", "homebrew/core/openssl"), "affectedDevices", int64(1), "lowDevices", int64(1), "overdueDevices", int64(0))
	wantFields(t, onlyRow(t, rows, "group", "groupName", "Design"), "devices", int64(1), "fixedDevices", int64(1), "removedDevices", int64(1), "insufficientEvidenceDevices", int64(1), "affectedDevices", int64(0), "overdueDevices", int64(0))

	overdue := []Row{}
	for _, candidate := range rows {
		if candidate["kind"] == "overdue-finding" {
			overdue = append(overdue, candidate)
		}
	}
	if len(overdue) != 2 {
		t.Fatalf("overdue rows = %#v", overdue)
	}
	wantFields(t, onlyRow(t, rows, "overdue-finding", "deviceID", fixture.reporting.String()), "package", "homebrew/core/curl", "severity", "critical", "daysOverdue", int64(5), "evidence", "reporting",
		"firstDetectedAt", fixture.generatedAt.Add(-20*day).Format(time.RFC3339Nano), "deadlineAt", fixture.generatedAt.Add(-5*day).Format(time.RFC3339Nano), "installedVersions", []string{"8.0"})
	wantFields(t, onlyRow(t, rows, "overdue-finding", "deviceID", fixture.stale.String()), "evidence", "stopped-reporting", "daysOverdue", int64(3))
	for _, candidate := range rows {
		if candidate["deviceID"] == fixture.revoked.String() {
			t.Fatalf("a revoked Mac's finding reached the report: %#v", candidate)
		}
	}

	// An accepted risk stays an open finding but leaves the overdue tallies and rows.
	// Only a CVE can be accepted, so give the curl findings one.
	for _, table := range []string{"advisory_finding_transitions", "advisory_findings"} {
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE `+table+` SET advisory_id = 'CVE-2024-0001' WHERE advisory_id = 'OSV-CURL'`); err != nil {
			t.Fatal(err)
		}
	}
	advisory := "CVE-2024-0001"
	covered := 0
	for _, candidate := range overdue {
		if candidate["advisoryID"] == "OSV-CURL" {
			covered++
		}
	}
	if covered == 0 {
		t.Fatalf("no overdue curl finding to accept: %#v", overdue)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_risk_acceptances (id, advisory_id, reason, accepted_at, expires_at) VALUES ($1, $2, 'accepted for the report test', $3, $4)`,
		uuid.New(), advisory, fixture.generatedAt.Add(-day), fixture.generatedAt.Add(day)); err != nil {
		t.Fatal(err)
	}
	accepted, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	wantFields(t, onlyRow(t, accepted.Rows, "severity", "severity", "critical"), "openFindings", int64(2), "overdueFindings", int64(2-covered))
	remaining := 0
	for _, candidate := range accepted.Rows {
		if candidate["kind"] == "overdue-finding" {
			remaining++
		}
	}
	if remaining != 2-covered {
		t.Fatalf("accepted risk still listed as overdue: %d rows, want %d", remaining, 2-covered)
	}

	// The Owner's deadline is the one source: a 30-day critical deadline
	// leaves neither curl finding overdue.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO runtime_settings (key, value, revision, updated_by_user_id, updated_by_session_id, updated_at) VALUES ('vulnerabilities.remediationDays.critical', '30', 1, $1, $2, $3)`, fixture.owner, uuid.New(), fixture.generatedAt); err != nil {
		t.Fatal(err)
	}
	relaxed, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	wantFields(t, onlyRow(t, relaxed.Rows, "severity", "severity", "critical"), "deadlineDays", int64(30), "openFindings", int64(2), "overdueFindings", int64(0))
	for _, candidate := range relaxed.Rows {
		if candidate["kind"] == "overdue-finding" {
			t.Fatalf("an Owner deadline was ignored: %#v", candidate)
		}
	}
}

type patchAdvisoryProvider func(context.Context, []advisory.MappedPackage) (advisory.ProviderResult, error)

func (provider patchAdvisoryProvider) Query(ctx context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
	return provider(ctx, packages)
}

func TestPatchComplianceRetainsEvidenceAcrossInconclusiveRefresh(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startReportSchema(t)
	db := harness.ApplicationPool()
	admin := harness.MigrationPool()
	exec := func(pool *pgxpool.Pool, statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, device := uuid.New(), uuid.New()
	detectedAt := time.Now().UTC().Truncate(time.Second).Add(-2 * day)
	exec(db, `INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at) VALUES (true, 1, 30, 1, 1, 1, $1)`, detectedAt)
	exec(db, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner, detectedAt)
	exec(db, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'attribution-mac', 'test', 'active', $2, $3, 'macos', '/opt/homebrew')`, device, detectedAt, owner)
	observation := seedPatchObservation(ctx, t, db, device, detectedAt)
	exec(db, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, 'formula', 'homebrew/core', 'curl', $2, $3, '{"installed":[{"version":"8.10.1"}]}')`, device, observation, detectedAt)

	provider := patchAdvisoryProvider(func(_ context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
		result := advisory.ProviderResult{State: advisory.ProviderAvailable}
		for _, pkg := range packages {
			switch pkg.Identity.Version {
			case "8.10.1", "8.11.0", "8.11.2":
				if pkg.Identity.Version == "8.11.2" {
					result.Incomplete = map[advisory.PackageIdentity]struct{}{pkg.Identity: {}}
				}
				fixedVersion := ""
				if pkg.Identity.Version == "8.10.1" {
					// A clean 8.12.0 contradicts the older assessment's threshold.
					fixedVersion = "8.13.0"
				}
				result.Findings = append(result.Findings, advisory.Finding{AdvisoryID: "OSV-SYNTH-ATTRIBUTION", Severity: "HIGH", AffectedRange: "[]", FixedVersion: fixedVersion, Source: "osv.dev", Identity: pkg.Identity, MappingConfidence: advisory.ConfidenceCurated})
			case "8.11.1":
				result.Incomplete = map[advisory.PackageIdentity]struct{}{pkg.Identity: {}}
			case "8.11.3":
				result.State = advisory.ProviderUnavailable
			}
		}
		return result, nil
	})
	service := advisory.NewService(db, advisory.NewCuratedMapper(), provider)
	refreshWithState := func(version string, state advisory.ProviderState) advisory.RefreshReceipt {
		t.Helper()
		if version == "" {
			exec(db, `DELETE FROM device_homebrew_inventory_current_packages WHERE device_id = $1`, device)
		} else {
			exec(db, `UPDATE device_homebrew_inventory_current_packages SET facts = jsonb_build_object('installed', jsonb_build_array(jsonb_build_object('version', $2::text))) WHERE device_id = $1`, device, version)
		}
		receipt, err := service.Refresh(ctx)
		if err != nil || receipt.ProviderState != state {
			t.Fatalf("refresh %s = %#v, %v; want provider %s", version, receipt, err, state)
		}
		return receipt
	}
	refresh := func(version string) advisory.RefreshReceipt {
		t.Helper()
		return refreshWithState(version, advisory.ProviderAvailable)
	}
	generator, err := NewPostgreSQLGenerator(db, 100)
	if err != nil {
		t.Fatal(err)
	}
	reportAt := func(start, observed time.Time) []Row {
		t.Helper()
		end := observed.Add(time.Second).UTC()
		document, err := generator.Generate(ctx, Inputs{Type: PatchCompliance, Window: Window{Start: start.UTC(), End: end}, GeneratedAt: end})
		if err != nil {
			t.Fatalf("Generate(patch-compliance): %v", err)
		}
		return document.Rows
	}

	detection := refresh("8.10.1")
	// Give the first detection a distinct clock without waiting between
	// refreshes. Time to patch must not start at the more recent assessment.
	exec(admin, `UPDATE advisory_refreshes SET completed_at = $2, provider_as_of = $2 WHERE id = $1`, detection.ID, detectedAt)
	exec(admin, `UPDATE advisory_finding_transitions SET occurred_at = $2 WHERE refresh_id = $1`, detection.ID, detectedAt)
	refresh("8.11.0") // A later affected version, without a new detection.
	unknown := refresh("8.11.1")
	var state string
	if err := db.QueryRow(ctx, `SELECT assessment_state FROM advisory_package_assessments WHERE refresh_id = $1 AND device_id = $2`, unknown.ID, device).Scan(&state); err != nil || state != "provider-unavailable" || unknown.FindingCount != 0 {
		t.Fatalf("middle refresh assessment = %q, findings = %d, error = %v; want inconclusive", state, unknown.FindingCount, err)
	}
	refreshWithState("8.11.3", advisory.ProviderUnavailable)
	unknownAgain := refresh("8.11.1")
	start := detectedAt.Add(-time.Hour)
	wantFields(t, onlyRow(t, reportAt(start, unknownAgain.ProviderAsOf), "severity", "severity", "high"), "openFindings", int64(1), "fixedFindings", int64(0), "timeToPatchDenominator", int64(0))

	resolved := refresh("8.12.0")
	rows := reportAt(start, resolved.ProviderAsOf)
	high := onlyRow(t, rows, "severity", "severity", "high")
	if got := high["fixedFindings"]; got != int64(1) {
		t.Errorf("confirmed fixes after inconclusive refresh = %v, want 1", got)
	}
	seconds := int64(resolved.ProviderAsOf.Sub(detectedAt) / time.Second)
	wantFields(t, high, "openFindings", int64(0), "insufficientEvidenceFindings", int64(0), "timeToPatchDenominator", int64(1), "medianTimeToPatchSeconds", seconds, "p90TimeToPatchSeconds", seconds)
	wantFields(t, onlyRow(t, rows, "package", "package", "homebrew/core/curl"), "fixedDevices", int64(1), "insufficientEvidenceDevices", int64(0))

	// The same advisory opens again. The earlier episode's assessments are
	// still present, but cannot establish a fix for this one.
	second := refresh("8.10.1")
	exec(db, `DELETE FROM advisory_findings WHERE refresh_id = $1`, second.ID)
	refresh("8.11.1")
	resolvedAgain := refresh("8.12.0")
	secondRows := reportAt(second.ProviderAsOf, resolvedAgain.ProviderAsOf)
	wantFields(t, onlyRow(t, secondRows, "severity", "severity", "high"), "fixedFindings", int64(0), "insufficientEvidenceFindings", int64(1), "timeToPatchDenominator", int64(0), "medianTimeToPatchSeconds", nil)

	// An incomplete answer that did report a finding is not a gap, even if
	// its finding row was later lost. The older assessment cannot replace it.
	third := refresh("8.11.0")
	partial := refresh("8.11.2")
	if partial.FindingCount != 1 {
		t.Fatalf("incomplete positive refresh reported %d findings, want 1", partial.FindingCount)
	}
	exec(db, `DELETE FROM advisory_findings WHERE refresh_id = $1`, partial.ID)
	refresh("8.11.1")
	resolvedAfterLoss := refresh("8.12.0")
	lostRows := reportAt(third.ProviderAsOf, resolvedAfterLoss.ProviderAsOf)
	wantFields(t, onlyRow(t, lostRows, "severity", "severity", "high"), "fixedFindings", int64(0), "insufficientEvidenceFindings", int64(1), "timeToPatchDenominator", int64(0))

	fourth := refresh("8.11.0")
	refresh("8.11.1")
	removed := refresh("")
	removedRows := reportAt(fourth.ProviderAsOf, removed.ProviderAsOf)
	wantFields(t, onlyRow(t, removedRows, "severity", "severity", "high"), "fixedFindings", int64(0), "removedFindings", int64(1), "timeToPatchDenominator", int64(0))
}

// An upgrade from one affected version to another leaves the finding open: the
// overdue row names the version the latest refresh assessed and keeps the
// original detection and deadline.
func TestPatchComplianceOverdueRowNamesTheCurrentlyAffectedVersions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	db := harness.ApplicationPool()
	refresh := uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, []any{refresh, fixture.generatedAt.Add(-time.Hour)}},
		{`INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version) VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'curl', '8.2', 'findings', 'OSS-Fuzz', 'curl', 'curated', 'test', '1')`, []any{refresh, fixture.reporting, fixture.observations[fixture.reporting]}},
		{`INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, source, mapping_confidence)
SELECT $1, $2, $3, 'formula', 'homebrew/core', 'curl', '8.2', advisory_id, 'CRITICAL', '[]'::jsonb, 'osv.dev', 'curated' FROM advisory_finding_transitions WHERE device_id = $2 AND token = 'curl'`, []any{refresh, fixture.reporting, fixture.observations[fixture.reporting]}},
	} {
		if _, err := db.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed %q: %v", statement.sql, err)
		}
	}
	generator, err := NewPostgreSQLGenerator(db, 100)
	if err != nil {
		t.Fatal(err)
	}
	document, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatalf("Generate(patch-compliance): %v", err)
	}
	wantFields(t, onlyRow(t, document.Rows, "overdue-finding", "deviceID", fixture.reporting.String()), "installedVersions", []string{"8.2"},
		"firstDetectedAt", fixture.generatedAt.Add(-20*day).Format(time.RFC3339Nano), "deadlineAt", fixture.generatedAt.Add(-5*day).Format(time.RFC3339Nano), "daysOverdue", int64(5), "severity", "critical")
	// No assessment of the stale Mac is retained: its detected version.
	wantFields(t, onlyRow(t, document.Rows, "overdue-finding", "deviceID", fixture.stale.String()), "installedVersions", []string{"8.0"})
}

// A resolution outlives the detection that opened it when the transition sweep
// falls between them. It is reported as insufficient evidence, not dropped.
func TestPatchComplianceCountsAResolutionWhoseDetectionAgedOut(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	// jq on the reporting Mac was detected 10 days ago and fixed 4 days ago,
	// and wget on the grouped Mac was detected 15 days ago and removed.
	if _, err := harness.ApplicationPool().Exec(ctx, `SELECT sweep_advisory_finding_transitions($1, 1000)`, fixture.generatedAt.Add(-8*day-time.Hour)); err != nil {
		t.Fatal(err)
	}
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	input := patchInput(fixture)
	input.Window.Start = fixture.generatedAt.Add(-7 * day)
	document, err := generator.Generate(ctx, input)
	if err != nil {
		t.Fatalf("Generate(patch-compliance): %v", err)
	}
	wantFields(t, onlyRow(t, document.Rows, "fleet", "", nil), "fixedFindings", int64(0), "removedFindings", int64(0), "insufficientEvidenceFindings", int64(3), "timeToPatchDenominator", int64(0))
	wantFields(t, onlyRow(t, document.Rows, "package", "package", "homebrew/core/jq"), "fixedDevices", int64(0), "insufficientEvidenceDevices", int64(2))
	wantFields(t, onlyRow(t, document.Rows, "package", "package", "homebrew/core/wget"), "removedDevices", int64(0), "insufficientEvidenceDevices", int64(1))
}

func TestPatchComplianceReportsUnknownFirstDetectionSeparatelyFromStaleReporting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE advisory_finding_transitions SET first_detection_known = false WHERE device_id = $1 AND token IN ('curl', 'openssl')`, fixture.reporting); err != nil {
		t.Fatal(err)
	}
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	document, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	wantFields(t, onlyRow(t, document.Rows, "package", "package", "homebrew/core/openssl"), "affectedDevices", int64(0), "insufficientEvidenceDevices", int64(1), "overdueDevices", int64(0))
	wantFields(t, onlyRow(t, document.Rows, "overdue-finding", "deviceID", fixture.reporting.String()), "package", "homebrew/core/curl", "firstDetectedAt", nil, "deadlineAt", nil, "daysOverdue", nil, "evidence", "first-detection-unknown")
	wantFields(t, onlyRow(t, document.Rows, "overdue-finding", "deviceID", fixture.stale.String()), "firstDetectedAt", fixture.generatedAt.Add(-18*24*time.Hour).Format(time.RFC3339Nano), "evidence", "stopped-reporting")
}

func TestPatchComplianceKeepsIncompleteFirstDetectionBesideKnownFinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	// Both findings affect the same package on the same reporting Mac. The
	// unknown detection is not old enough to appear in the overdue details.
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO advisory_finding_transitions
		(refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity, first_detection_known)
		SELECT refresh_id, device_id, kind, tap_key, token, 'OSV-SSL-UNKNOWN', transition_kind, installed_versions, occurred_at, 'low', false
		FROM advisory_finding_transitions WHERE device_id = $1 AND advisory_id = 'OSV-SSL'`, fixture.reporting); err != nil {
		t.Fatal(err)
	}
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	document, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	wantFields(t, onlyRow(t, document.Rows, "package", "package", "homebrew/core/openssl"), "devices", int64(1), "affectedDevices", int64(1), "insufficientEvidenceDevices", int64(1), "overdueDevices", int64(0))
	wantFields(t, onlyRow(t, document.Rows, "severity", "severity", "low"), "openFindings", int64(2), "overdueFindings", int64(0))
}

func TestPatchComplianceSortsMultipleKnownAndUnknownOverdueDeadlines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	db := harness.MigrationPool()
	if _, err := db.Exec(ctx, `UPDATE advisory_finding_transitions SET first_detection_known = false WHERE device_id = $1 AND advisory_id = 'OSV-CURL'`, fixture.reporting); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO advisory_finding_transitions
		(refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity, first_detection_known)
		SELECT refresh_id, device_id, kind, tap_key, token,
			CASE WHEN device_id = $1 THEN 'OSV-CURL-KNOWN' ELSE 'OSV-CURL-UNKNOWN' END,
			transition_kind, installed_versions, occurred_at, severity, device_id = $1
		FROM advisory_finding_transitions WHERE device_id IN ($1, $2) AND advisory_id = 'OSV-CURL'`, fixture.reporting, fixture.stale); err != nil {
		t.Fatal(err)
	}
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	document, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, row := range document.Rows {
		if row["kind"] == "overdue-finding" {
			order = append(order, row["deviceName"].(string)+" "+row["advisoryID"].(string))
		}
	}
	want := []string{"reporting-mac OSV-CURL-KNOWN", "stale-mac OSV-CURL", "reporting-mac OSV-CURL", "stale-mac OSV-CURL-UNKNOWN"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("overdue row order = %v, want %v", order, want)
	}
	// A page can end between two overdue details. The typed stream must give
	// the same JSON bytes and cursor as the digest's map rows, including the
	// null clocks on unknown detections.
	input := patchInput(fixture)
	split := len(document.Rows) - len(want) + 1
	cursor := pageCursor{scope: cursorScope(input), generatedAt: input.GeneratedAt.UTC()}
	next := cursor.continueAfter(rowSortKey(document.Rows[split-1])).encode()
	for _, page := range []struct {
		after, next string
		rows        []Row
	}{{"", next, document.Rows[:split]}, {next, "", document.Rows[split:]}} {
		expected := struct {
			Document
			NextCursor string `json:"nextCursor,omitempty"`
		}{Document: document, NextCursor: page.next}
		expected.Rows = page.rows
		raw, err := json.Marshal(expected)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := generator.Page(ctx, input, page.after, PageBounds{Rows: split, Bytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, actual) {
			t.Fatalf("patch page JSON differs after %q: got %s, want %s", page.after, actual, raw)
		}
	}
}

func TestPatchComplianceIncludesRetainedLegacyAssessmentBeforeSuccessfulRefresh(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	db := harness.MigrationPool()
	// Simulate a pre-step open detection that was swept while its assessment
	// survived. A newer failed refresh did not close the finding.
	if _, err := db.Exec(ctx, `DELETE FROM advisory_finding_transitions WHERE device_id = $1 AND advisory_id = 'OSV-SSL'`, fixture.reporting); err != nil {
		t.Fatal(err)
	}
	// Leave no current inventory row that could independently create a
	// package summary after the legacy assessment is superseded.
	if _, err := db.Exec(ctx, `DELETE FROM device_homebrew_inventory_current_packages WHERE device_id = $1 AND kind = 'formula' AND tap_key = 'homebrew/core' AND token = 'openssl'`, fixture.reporting); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE advisory_refreshes SET completed_at = $1
		WHERE id = (SELECT refresh_id FROM advisory_findings WHERE device_id = $2 AND advisory_id = 'OSV-SSL')`, fixture.generatedAt.Add(-2*time.Hour), fixture.reporting); err != nil {
		t.Fatal(err)
	}
	addRefresh := func(state string, at time.Time, protected bool) {
		t.Helper()
		if _, err := db.Exec(ctx, `INSERT INTO advisory_refreshes
			(id, provider, provider_state, inventory_as_of, provider_as_of, completed_at, transition_retention_protected)
			VALUES ($1, 'osv', $2, $3, $3, $3, $4)`, uuid.New(), state, at, protected); err != nil {
			t.Fatal(err)
		}
	}
	addRefresh("unavailable", fixture.generatedAt.Add(-time.Hour), false)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	document, err := generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	wantFields(t, onlyRow(t, document.Rows, "package", "package", "homebrew/core/openssl"), "affectedDevices", int64(0), "insufficientEvidenceDevices", int64(1), "overdueDevices", int64(0))
	wantFields(t, onlyRow(t, document.Rows, "fleet", "", nil), "openFindings", int64(3), "overdueFindings", int64(2))
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		findings, err := patchcompliance.LoadOpenFindings(ctx, tx)
		if err != nil {
			return err
		}
		var matches int
		for _, finding := range findings {
			if finding.AdvisoryID != "OSV-SSL" {
				continue
			}
			matches++
			if finding.DeviceID != fixture.reporting || finding.FirstDetectionKnown || !finding.DetectedAt.IsZero() || finding.Severity != "low" || !reflect.DeepEqual(finding.InstalledVersions, []string{"3.0"}) {
				t.Errorf("legacy finding = %+v; want the retained assessment with no detection time", finding)
			}
		}
		if matches != 1 {
			t.Errorf("legacy open findings = %d; want one", matches)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var detections int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM advisory_finding_transitions WHERE advisory_id = 'OSV-SSL'`).Scan(&detections); err != nil || detections != 0 {
		t.Fatalf("legacy finding transitions = %d, %v; want none", detections, err)
	}

	// A later successful refresh that does not report the finding supersedes
	// the legacy snapshot. Do not fall back to an older positive assessment.
	addRefresh("available", fixture.generatedAt.Add(-30*time.Minute), true)
	document, err = generator.Generate(ctx, patchInput(fixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range document.Rows {
		if candidate["kind"] == "package" && candidate["package"] == "homebrew/core/openssl" {
			t.Fatalf("superseded legacy package still reported: %#v", candidate)
		}
	}
	wantFields(t, onlyRow(t, document.Rows, "fleet", "", nil), "openFindings", int64(2), "overdueFindings", int64(2))
}

// AC4: the console page, the CSV and JSON export and a scheduled digest are
// one generation over one window, so they carry identical counts.
func TestPatchComplianceDigestAndExportsCarryTheSameWindowAndCounts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	fixture := seedPatchComplianceState(ctx, t, harness)
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	// The schedule fell due at the fixture's instant, so its year-long window
	// holds every fixture event on any date. The worker still runs on the wall
	// clock, which its database lease is checked against.
	now := time.Now().UTC().Truncate(time.Microsecond)
	due := fixture.generatedAt
	scheduleID := uuid.New()
	windowSeconds := int64(365 * day / time.Second)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,86400,$3,$4,$5,$5)`, scheduleID, creator, windowSeconds, due, due.Add(-day)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'patch-compliance')`, scheduleID); err != nil {
		t.Fatalf("schedule the patch-compliance digest: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, scheduleID, identity); err != nil {
		t.Fatal(err)
	}
	worker := DueWorker{Pool: harness.ApplicationPool(), Schedules: NewPostgreSQLScheduleStore(harness.ApplicationPool()), Generator: generator, Outbox: NewPostgreSQLDigestOutboxWriter()}
	prepared, err := worker.RunNextDue(ctx, now)
	if err != nil || !prepared {
		t.Fatalf("RunNextDue() = %v, %v", prepared, err)
	}
	var stored []byte
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT documents FROM report_digests WHERE schedule_id=$1`, scheduleID).Scan(&stored)
	}); err != nil {
		t.Fatal(err)
	}
	var digest []json.RawMessage
	if err := json.Unmarshal(stored, &digest); err != nil || len(digest) != 1 {
		t.Fatalf("digest documents = %s, %v", stored, err)
	}
	var scheduled Document
	if err := json.Unmarshal(digest[0], &scheduled); err != nil || scheduled.Type != PatchCompliance {
		t.Fatalf("digest document = %s, %v", digest[0], err)
	}
	// The console and the export ask for the same window at the same instant.
	direct, err := generator.Generate(ctx, Inputs{Type: PatchCompliance, Window: utcWindow(scheduled.Window), GeneratedAt: scheduled.GeneratedAt.UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if !direct.Window.Start.Equal(due.Add(-365*day)) || !direct.Window.End.Equal(due) {
		t.Fatalf("digest window = %+v, want the schedule's year to its due time", direct.Window)
	}
	wantFields(t, onlyRow(t, direct.Rows, "fleet", "", nil), "fixedFindings", int64(3), "timeToPatchDenominator", int64(3), "removedFindings", int64(1), "insufficientEvidenceFindings", int64(1))
	exported, err := json.Marshal(direct)
	if err != nil {
		t.Fatal(err)
	}
	var left, right any
	if json.Unmarshal(exported, &left) != nil || json.Unmarshal(digest[0], &right) != nil || !reflect.DeepEqual(left, right) {
		t.Fatalf("the digest differs from the JSON export:\nexport %s\ndigest %s", exported, digest[0])
	}

	raw, err := documentCSV(direct)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(records) != len(direct.Rows)+1 {
		t.Fatalf("CSV has %d records for %d rows: %v", len(records), len(direct.Rows), err)
	}
	header := map[string]int{}
	for index, column := range records[0] {
		header[column] = index
	}
	for index, record := range records[1:] {
		for column, value := range direct.Rows[index] {
			if _, ok := header[column]; !ok {
				t.Fatalf("CSV missing JSON column %q", column)
			}
			cell := record[header[column]]
			want, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			switch v := value.(type) {
			case nil:
				want = nil
			case []string:
				want = []byte(strings.Join(v, ", "))
			case string:
				want = []byte(v)
				if strings.HasSuffix(column, "At") {
					instant, err := time.Parse(time.RFC3339Nano, v)
					if err != nil {
						t.Fatal(err)
					}
					got, err := time.Parse(time.DateTime, cell)
					if err != nil || !got.Equal(instant) {
						t.Fatalf("CSV timestamp %q differs from %q", cell, v)
					}
					continue
				}
			}
			if cell != string(want) {
				t.Fatalf("CSV row %d %s = %q, JSON value %s", index, column, cell, want)
			}
		}
	}
}

// Count rows crossing the database boundary without relying on wall-clock timing.
type coverageTracer struct {
	statementCounter
	rows int64
}

func (tr *coverageTracer) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	tr.rows += data.CommandTag.RowsAffected()
}

func TestPatchCoverageReturnsOnlyTotalsAtReportingBoundary(t *testing.T) {
	ctx := t.Context()
	harness := startReportSchema(t)
	f := seedPatchComplianceState(ctx, t, harness)
	db := harness.ApplicationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints
		(id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix)
		VALUES ($1, 'no-inventory', 'test', 'active', $2, $3, 'macos', '/opt/homebrew')`, uuid.New(), f.generatedAt, f.owner); err != nil {
		t.Fatal(err)
	}
	tracer := &coverageTracer{}
	config := db.Config().ConnConfig.Copy()
	config.Tracer = tracer
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The grouped Mac last reported exactly two days ago. Its older observation
	// must not count against it. One Mac has no inventory and one is stale.
	for _, tc := range []struct {
		offset time.Duration
		stale  int64
	}{{-time.Nanosecond, 2}, {0, 2}, {time.Nanosecond, 3}} {
		tracer.rows = 0
		got, err := patchCoverage(ctx, tx, f.generatedAt.Add(tc.offset), 2*day)
		if err != nil {
			t.Fatal(err)
		}
		if got.devices != 4 || got.stale != tc.stale {
			t.Errorf("offset %s: got %d active and %d stale, want 4 and %d", tc.offset, got.devices, got.stale, tc.stale)
		}
		if tracer.rows > 2 {
			t.Errorf("coverage read %d rows, want at most one total row and one refresh", tracer.rows)
		}
	}
}
