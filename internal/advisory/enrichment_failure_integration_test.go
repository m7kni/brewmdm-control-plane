package advisory

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// verifiedSources reports one curl advisory from OSV. With spendBudget it
// answers only once the refresh budget has run out.
type verifiedSources struct{ spendBudget bool }

func (sources verifiedSources) Query(ctx context.Context, packages []MappedPackage) (ProviderResult, error) {
	if sources.spendBudget {
		<-ctx.Done()
	}
	result := ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: map[string]ProviderState{"osv": ProviderAvailable, "nvd": ProviderAvailable}}
	for _, pkg := range packages {
		result.Findings = append(result.Findings, Finding{AdvisoryID: "CVE-2026-0001", Severity: "HIGH", AffectedRange: "[]", FixedVersion: "8.10.2", Source: "osv.dev", Identity: pkg.Identity, MappingConfidence: pkg.Mapping.Confidence})
	}
	return result, nil
}

func advisoryProviderStates(ctx context.Context, t *testing.T, harness *testdb.Harness) map[string]string {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT provider,state FROM advisory_provider_health`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	states := map[string]string{}
	for rows.Next() {
		var provider, state string
		if err := rows.Scan(&provider, &state); err != nil {
			t.Fatal(err)
		}
		states[provider] = state
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return states
}

// A finding the advisory sources verified is stored whatever happens to its
// exploitation signals. A signal that could not be read is unknown, not false.
func TestRefreshKeepsVerifiedFindingsWhenEnrichmentFails(t *testing.T) {
	harness := startAdvisoryReadSchema(t)
	ctx := t.Context()
	pool := harness.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "fixture", "8.10.1")
	failing := map[string]bool{}
	service := NewServiceWithEnricher(pool, NewCuratedMapper(), verifiedSources{}, fakeEnricher(t, &fakeUpstreams{answer: exploitationAnswer(failing)}))
	for _, step := range []struct {
		name            string
		failing         []string
		scored, checked bool
	}{
		{name: "both sources answer", scored: true, checked: true},
		{name: "both sources fail", failing: []string{epssHost, kevHost}},
		{name: "only KEV fails", failing: []string{kevHost}, scored: true},
		{name: "only EPSS fails", failing: []string{epssHost}, checked: true},
	} {
		clear(failing)
		want := map[string]string{"osv": "available", "nvd": "available", "epss": "available", "kev": "available"}
		for _, host := range step.failing {
			failing[host] = true
			want[map[string]string{epssHost: "epss", kevHost: "kev"}[host]] = "unavailable"
		}
		receipt, err := service.Refresh(ctx)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if receipt.ProviderState != ProviderAvailable || receipt.FindingCount != 1 {
			t.Errorf("%s: receipt = %#v, want the verified finding", step.name, receipt)
		}
		var assessment string
		if err := pool.QueryRow(ctx, `SELECT assessment_state FROM advisory_package_assessments WHERE refresh_id=$1`, receipt.ID).Scan(&assessment); err != nil || assessment != "findings" {
			t.Errorf("%s: assessment = %q, %v", step.name, assessment, err)
		}
		var scored, checked, asOf bool
		if err := pool.QueryRow(ctx, `SELECT epss_score IS NOT NULL AND epss_percentile IS NOT NULL,known_exploited IS NOT NULL,exploitation_as_of IS NOT NULL FROM advisory_findings WHERE refresh_id=$1 AND advisory_id='CVE-2026-0001'`, receipt.ID).Scan(&scored, &checked, &asOf); err != nil {
			t.Errorf("%s: read the finding: %v", step.name, err)
		} else if scored != step.scored || checked != step.checked || asOf != (step.scored || step.checked) {
			t.Errorf("%s: scored=%t checked=%t dated=%t, want scored=%t checked=%t", step.name, scored, checked, asOf, step.scored, step.checked)
		}
		if got := advisoryProviderStates(ctx, t, harness); !maps.Equal(got, want) {
			t.Errorf("%s: provider health = %v, want %v", step.name, got, want)
		}
	}
	var detected, resolved int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE transition_kind='detected'),count(*) FILTER (WHERE transition_kind='resolved') FROM advisory_finding_transitions`).Scan(&detected, &resolved); err != nil || detected != 1 || resolved != 0 {
		t.Errorf("transitions: detected=%d resolved=%d err=%v, want one open finding", detected, resolved, err)
	}
}

// The advisory sources may use their whole budget. The exploitation sources
// still get their own.
func TestEnrichmentDoesNotDependOnWhatTheSourcesLeft(t *testing.T) {
	harness := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "fixture", "8.10.1")
	service := NewServiceWithEnricher(harness.ApplicationPool(), NewCuratedMapper(), verifiedSources{spendBudget: true}, fakeEnricher(t, &fakeUpstreams{answer: exploitationAnswer(nil)}))
	service.refreshTimeout = 2 * time.Second
	receipt, err := service.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var exploited *bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT known_exploited FROM advisory_findings WHERE refresh_id=$1`, receipt.ID).Scan(&exploited); err != nil || exploited == nil || !*exploited {
		t.Fatalf("known exploited = %v, %v; states = %v", exploited, err, advisoryProviderStates(ctx, t, harness))
	}
}
