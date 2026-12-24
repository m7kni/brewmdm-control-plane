package advisory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestFindingTransitionsAreAppendOnlyAndUnavailableNeverResolves(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "transition-device", "8.10.1")
	acceptedAt := time.Now().UTC()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		diagnosticCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hostBefore := time.Now().UTC()
		var databaseAt time.Time
		err := harness.ApplicationPool().QueryRow(diagnosticCtx, `SELECT clock_timestamp()`).Scan(&databaseAt)
		hostAfter := time.Now().UTC()
		// Never print a raw database error: it can contain row values.
		t.Logf("failure clocks: fixture_inventory_at=%s host_before=%s database_at=%s host_after=%s database_sample_ok=%t", acceptedAt.Format(time.RFC3339Nano), hostBefore.Format(time.RFC3339Nano), databaseAt.UTC().Format(time.RFC3339Nano), hostAfter.Format(time.RFC3339Nano), err == nil)
	})
	mapper := NewCuratedMapper()
	mapping := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
	pkg := currentPackage{deviceID: uuid.MustParse(deviceID), observationID: uuid.MustParse(observationID), kind: "formula", tap: "homebrew/core", token: "curl", version: "8.10.1", acceptedAt: acceptedAt, mapping: mapping}
	finding := Finding{AdvisoryID: "OSV-A", Severity: "HIGH", AffectedRange: "[]", FixedVersion: "8.10.2", Source: "osv.dev", Identity: mapping.Identity, MappingConfidence: ConfidenceCurated}
	service := &Service{pool: harness.ApplicationPool()}

	if _, err := service.persist(ctx, []currentPackage{pkg}, acceptedAt, ProviderResult{State: ProviderAvailable, Findings: []Finding{finding}}); err != nil {
		t.Fatalf("persist detection: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, acceptedAt, ProviderResult{State: ProviderUnavailable}); err != nil {
		t.Fatalf("persist unavailable refresh: %v", err)
	}
	assertStoredTransitions(ctx, t, harness, []storedTransition{{kind: transitionDetected, versions: `["8.10.1"]`}})

	if _, err := service.persist(ctx, nil, acceptedAt, ProviderResult{State: ProviderAvailable}); err != nil {
		t.Fatalf("persist uninstall resolution: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, acceptedAt, ProviderResult{State: ProviderAvailable, Findings: []Finding{finding}}); err != nil {
		t.Fatalf("persist repeated detection: %v", err)
	}
	pkg.version = "8.10.2"
	pkg.mapping = mapper.Map(HomebrewPackage{Kind: pkg.kind, Tap: pkg.tap, Token: pkg.token, Version: pkg.version})
	if _, err := service.persist(ctx, []currentPackage{pkg}, acceptedAt, ProviderResult{State: ProviderAvailable}); err != nil {
		t.Fatalf("persist no-longer-reported resolution: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, acceptedAt, ProviderResult{State: ProviderAvailable}); err != nil {
		t.Fatalf("persist unchanged recomputation: %v", err)
	}
	assertStoredTransitions(ctx, t, harness, []storedTransition{
		{kind: transitionDetected, versions: `["8.10.1"]`},
		{kind: transitionResolved, reason: resolutionUninstalled, versions: `["8.10.1"]`},
		{kind: transitionDetected, versions: `["8.10.1"]`},
		{kind: transitionResolved, reason: resolutionNoLongerReported, versions: `["8.10.2"]`},
	})
	// Finding snapshots are intentionally sweepable mutable projections. Their
	// removal must not erase the independent append-only transition evidence.
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM advisory_findings`); err != nil {
		t.Fatalf("sweep mutable findings: %v", err)
	}
	assertStoredTransitions(ctx, t, harness, []storedTransition{
		{kind: transitionDetected, versions: `["8.10.1"]`},
		{kind: transitionResolved, reason: resolutionUninstalled, versions: `["8.10.1"]`},
		{kind: transitionDetected, versions: `["8.10.1"]`},
		{kind: transitionResolved, reason: resolutionNoLongerReported, versions: `["8.10.2"]`},
	})
	if err := retention.NewRuntimePolicyService(harness.ApplicationPool(), nil).Ensure(ctx); err != nil {
		t.Fatalf("seed runtime and transition retention policies: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE advisory_finding_transition_retention SET retention_days=1,updated_at=clock_timestamp() WHERE id`); err != nil {
		t.Fatalf("select independent transition retention policy: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE advisory_finding_transitions SET occurred_at = clock_timestamp() - interval '2 days' WHERE transition_sequence = (SELECT min(transition_sequence) FROM advisory_finding_transitions)`); err != nil {
		t.Fatalf("age transition beyond independent policy: %v", err)
	}
	if _, affected, err := retention.NewService(harness.ApplicationPool(), nil).SweepFindingTransitions(ctx, 10); err != nil || affected != 1 {
		t.Fatalf("SweepFindingTransitions() affected=%d err=%v", affected, err)
	}
	assertStoredTransitions(ctx, t, harness, []storedTransition{
		{kind: transitionResolved, reason: resolutionUninstalled, versions: `["8.10.1"]`},
		{kind: transitionDetected, versions: `["8.10.1"]`},
		{kind: transitionResolved, reason: resolutionNoLongerReported, versions: `["8.10.2"]`},
	})
	page, err := NewReadService(harness.ApplicationPool(), 10).FindingTransitions(ctx, owner, FindingTransitionQuery{Search: "curl", State: transitionResolved})
	if err != nil || page.Truncated || len(page.Items) != 2 {
		t.Fatalf("FindingTransitions() = %#v, %v", page, err)
	}
	if page.Items[0].Identity != "homebrew/core/curl" || page.Items[0].AdvisoryID != "OSV-A" || page.Items[0].Transition != transitionResolved || page.Items[0].AffectedDevices != 1 {
		t.Fatalf("latest transition = %#v", page.Items[0])
	}
	if noMatch, err := NewReadService(harness.ApplicationPool(), 10).FindingTransitions(ctx, owner, FindingTransitionQuery{Search: `%_missing`, State: transitionResolved}); err != nil || len(noMatch.Items) != 0 {
		t.Fatalf("literal wildcard search = %#v, %v", noMatch, err)
	}
}

// Exercise real PostgreSQL constraint failures, including a finding whose row
// details must not escape in an unavailable error.
func TestPersistUnavailablePreservesStageAndSQLStateWithoutValues(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "diagnostic-device", "8.10.1")
	mapping := NewCuratedMapper().Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
	pkg := currentPackage{deviceID: uuid.MustParse(deviceID), observationID: uuid.MustParse(observationID), kind: "formula", tap: "homebrew/core", token: "curl", version: "8.10.1", mapping: mapping}
	service := &Service{pool: harness.ApplicationPool()}
	for _, test := range []struct {
		name      string
		stage     string
		inventory time.Time
		findings  []Finding
	}{
		{name: "refresh constraint", stage: "insert_refresh", inventory: time.Now().UTC().Add(24 * time.Hour)},
		{name: "finding constraint", stage: "insert_finding", findings: []Finding{{AdvisoryID: "private-advisory-value", Severity: "HIGH", AffectedRange: `{"private-row-value":true}`, Source: "osv.dev", Identity: mapping.Identity, MappingConfidence: ConfidenceCurated}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := service.persist(ctx, []currentPackage{pkg}, test.inventory, ProviderResult{State: ProviderAvailable, Findings: test.findings})
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("persist must wrap ErrUnavailable, got %v", err)
			}
			want := ErrUnavailable.Error() + ": stage=" + test.stage + " sqlstate=23514"
			if err.Error() != want {
				t.Errorf("persist diagnostics = %q, want %q", err, want)
			}
			if strings.Contains(err.Error(), "private-") || strings.Contains(err.Error(), deviceID) {
				t.Error("persist diagnostics leaked row values")
			}
			var count int
			if queryErr := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM advisory_refreshes`).Scan(&count); queryErr != nil || count != 0 {
				t.Fatalf("failed refresh was not rolled back: count=%d query_ok=%t", count, queryErr == nil)
			}
		})
	}
}

func TestFindingTransitionsRetainCaskKind(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "cask-transition-device", "130.0")
	acceptedAt := time.Now().UTC()
	mapping := NewCuratedMapper().Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: "130.0"})
	pkg := currentPackage{deviceID: uuid.MustParse(deviceID), observationID: uuid.MustParse(observationID), kind: "cask", tap: "homebrew/cask", token: "firefox", version: "130.0", acceptedAt: acceptedAt, mapping: mapping}
	finding := Finding{AdvisoryID: "CVE-2026-0001", Severity: "HIGH", AffectedRange: "[]", Source: "nvd.nist.gov", Identity: mapping.Identity, MappingConfidence: ConfidenceCurated}

	if _, err := (&Service{pool: harness.ApplicationPool()}).persist(ctx, []currentPackage{pkg}, acceptedAt, ProviderResult{Provider: "nvd", State: ProviderAvailable, Findings: []Finding{finding}}); err != nil {
		t.Fatalf("persist cask detection: %v", err)
	}
	page, err := NewReadService(harness.ApplicationPool(), 10).FindingTransitions(ctx, owner, FindingTransitionQuery{Search: "firefox", State: transitionDetected})
	if err != nil || page.Truncated || len(page.Items) != 1 {
		t.Fatalf("FindingTransitions() = %#v, %v", page, err)
	}
	if item := page.Items[0]; item.Kind != "cask" || item.Identity != "homebrew/cask/firefox" || item.AdvisoryID != "CVE-2026-0001" {
		t.Fatalf("cask transition = %#v", item)
	}
}

type storedTransition struct {
	kind     string
	reason   string
	versions string
}

func assertStoredTransitions(ctx context.Context, t *testing.T, harness *testdb.Harness, want []storedTransition) {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT transition_kind,COALESCE(resolution_reason,''),installed_versions::text FROM advisory_finding_transitions ORDER BY transition_sequence`)
	if err != nil {
		t.Fatalf("query transitions: %v", err)
	}
	defer rows.Close()
	var got []storedTransition
	for rows.Next() {
		var transition storedTransition
		if err := rows.Scan(&transition.kind, &transition.reason, &transition.versions); err != nil {
			t.Fatalf("scan transition: %v", err)
		}
		got = append(got, transition)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read transitions: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("transitions = %#v, want %#v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("transition[%d] = %#v, want %#v", index, got[index], want[index])
		}
	}
}
