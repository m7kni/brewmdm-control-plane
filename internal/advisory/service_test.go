package advisory

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRefreshContextAppliesTheRefreshDeadline(t *testing.T) {
	ctx, cancel := refreshContext(context.Background(), 0)
	defer cancel()

	select {
	case <-ctx.Done():
		if err := ctx.Err(); err != context.DeadlineExceeded {
			t.Fatalf("refresh context error = %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(time.Second):
		t.Fatal("refresh context did not apply its deadline")
	}
}

func TestAssessmentStateDoesNotConflateUnavailableAndZeroFindings(t *testing.T) {
	mapping := Mapping{Status: MappingMapped, Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.10.1"}}
	if got := assessmentState(mapping, ProviderAvailable, map[PackageIdentity][]Finding{}); got != "zero-findings" {
		t.Fatalf("available empty findings = %q, want zero-findings", got)
	}
	if got := assessmentState(mapping, ProviderUnavailable, map[PackageIdentity][]Finding{}); got != "provider-unavailable" {
		t.Fatalf("unavailable provider = %q, want provider-unavailable", got)
	}
	if got := assessmentState(Mapping{Status: MappingUnmapped}, ProviderAvailable, nil); got != "unmapped" {
		t.Fatalf("unmapped package = %q, want unmapped", got)
	}
}

func TestPlanFindingTransitionsKeepsHistoryTruthful(t *testing.T) {
	deviceID := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	key := findingTransitionKey{deviceID: deviceID, kind: "formula", tap: "homebrew/core", token: "curl", advisoryID: "OSV-A"}
	open := map[findingTransitionKey][]string{key: {"8.10.1"}}
	current := map[findingTransitionKey][]string{key: {"8.10.1"}}
	installed := map[installedPackageKey][]string{{deviceID: deviceID, kind: "formula", tap: "homebrew/core", token: "curl"}: {"8.10.2"}}

	assertTransitionPlan(t, planFindingTransitions(ProviderAvailable, nil, current, installed), []plannedFindingTransition{{key: key, installedVersions: []string{"8.10.1"}, kind: transitionDetected}})
	assertTransitionPlan(t, planFindingTransitions(ProviderAvailable, open, nil, installed), []plannedFindingTransition{{key: key, installedVersions: []string{"8.10.2"}, kind: transitionResolved, resolutionReason: resolutionNoLongerReported}})
	assertTransitionPlan(t, planFindingTransitions(ProviderAvailable, open, nil, nil), []plannedFindingTransition{{key: key, installedVersions: []string{"8.10.1"}, kind: transitionResolved, resolutionReason: resolutionUninstalled}})
	assertTransitionPlan(t, planFindingTransitions(ProviderUnavailable, open, nil, nil), nil)
	assertTransitionPlan(t, planFindingTransitions(ProviderDisabled, open, nil, nil), nil)
	assertTransitionPlan(t, planFindingTransitions(ProviderAvailable, open, current, installed), nil)
}

func assertTransitionPlan(t *testing.T, got, want []plannedFindingTransition) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("plan length = %d, want %d: %#v", len(got), len(want), got)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %#v, want %#v", got, want)
	}
}
