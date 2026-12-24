package patchcompliance

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestGradeMapsProviderSeveritiesToTheClosedVocabulary(t *testing.T) {
	for raw, want := range map[string]string{"CRITICAL": "critical", " high ": "high", "MODERATE": "medium", "Medium": "medium", "low": "low", "": "unrated", "9.8": "unrated", "NONE": "unrated"} {
		if got := Grade(raw); got != want {
			t.Errorf("Grade(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := Worst([]string{"LOW", "bogus", "HIGH", "MODERATE"}); got != "high" {
		t.Fatalf("Worst = %q", got)
	}
	if got := Worst(nil); got != "unrated" {
		t.Fatalf("Worst(nil) = %q", got)
	}
}

func TestOutcomeCountsOnlyAVersionChangeAsAFix(t *testing.T) {
	const unchanged = "no_longer_reported"
	cases := []struct {
		name     string
		evidence Resolution
		want     string
	}{
		{"new version", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{""}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}}, OutcomeFixed},
		{"same version", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{""}, Installed: []string{"1.6"}, Assessed: []string{"1.6"}}, OutcomeInsufficientEvidence},
		{"old version kept beside the new one", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{""}, Installed: []string{"1.6", "1.7"}, Assessed: []string{"1.6", "1.7"}}, OutcomeInsufficientEvidence},
		{"removed", Resolution{Reason: "uninstalled", Detected: []string{"1.6"}, Installed: []string{"1.6"}}, OutcomeRemoved},
		{"unknown reason", Resolution{Reason: "stopped", Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}}, ""},
		{"unknown reason without a detection", Resolution{Reason: "stopped"}, ""},
		{"fix without a retained detection", Resolution{Reason: unchanged, LastAffected: []string{"1.6"}, FixedVersions: []string{"1.7"}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}}, OutcomeInsufficientEvidence},
		{"removal without a retained detection", Resolution{Reason: "uninstalled", Installed: []string{"1.6"}}, OutcomeInsufficientEvidence},
		{"no retained last affected assessment", Resolution{Reason: unchanged, Detected: []string{"1.6"}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}}, OutcomeInsufficientEvidence},
		{"last affected version still installed", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.7"}, FixedVersions: []string{""}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}}, OutcomeInsufficientEvidence},
		{"back to the detected version", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.7"}, FixedVersions: []string{""}, Installed: []string{"1.6"}, Assessed: []string{"1.6"}}, OutcomeInsufficientEvidence},
		{"installed version not assessed", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{""}, Installed: []string{"1.7"}}, OutcomeInsufficientEvidence},
		{"one of two installed versions not assessed", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{""}, Installed: []string{"1.7", "1.8"}, Assessed: []string{"1.8"}}, OutcomeInsufficientEvidence},
		{"withdrawn elsewhere", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{""}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}, Contradicted: true}, OutcomeInsufficientEvidence},
		{"withdrawn elsewhere at the named fixed version", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{"1.7"}, Installed: []string{"1.7_2"}, Contradicted: true}, OutcomeFixed},
		{"below the named fixed version", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{"1.8"}, Installed: []string{"1.7"}, Assessed: []string{"1.7"}}, OutcomeInsufficientEvidence},
		{"named fixed version not comparable", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6"}, FixedVersions: []string{"1.8-rc1"}, Installed: []string{"1.8"}, Assessed: []string{"1.8"}}, OutcomeFixed},
		{"one affected version had no named fix and nothing was assessed", Resolution{Reason: unchanged, Detected: []string{"1.6"}, LastAffected: []string{"1.6", "2.0"}, FixedVersions: []string{"", "1.7"}, Installed: []string{"2.1"}}, OutcomeInsufficientEvidence},
	}
	for _, item := range cases {
		if got := Outcome(item.evidence); got != item.want {
			t.Errorf("%s: Outcome = %q, want %q", item.name, got, item.want)
		}
	}
}

func TestPercentileIsNearestRankWithAnEmptyDenominator(t *testing.T) {
	durations := []time.Duration{5, 1, 4, 2, 3, 10, 9, 8, 7, 6}
	if got, ok := Percentile(durations, 50); !ok || got != 5 {
		t.Fatalf("median = %v %v", got, ok)
	}
	if got, ok := Percentile(durations, 90); !ok || got != 9 {
		t.Fatalf("p90 = %v %v", got, ok)
	}
	if got, ok := Percentile([]time.Duration{7}, 90); !ok || got != 7 {
		t.Fatalf("single p90 = %v %v", got, ok)
	}
	if _, ok := Percentile(nil, 50); ok {
		t.Fatal("an empty denominator has no median")
	}
	if durations[0] != 5 {
		t.Fatal("Percentile reordered its input")
	}
}

func TestDeadlineAtUsesTheSeverityDeadlineAndNoneForUnrated(t *testing.T) {
	detected := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	deadlines := runtimesettings.RemediationDeadlines{Critical: 15, High: 30, Medium: 90, Low: 180}
	if at, ok := DeadlineAt(deadlines, SeverityCritical, detected); !ok || !at.Equal(detected.AddDate(0, 0, 15)) {
		t.Fatalf("critical deadline = %v %v", at, ok)
	}
	if _, ok := DeadlineAt(deadlines, SeverityUnrated, detected); ok {
		t.Fatal("an unrated finding has no deadline")
	}
	stale := OpenFinding{}
	if !stale.Stale(detected, time.Hour) {
		t.Fatal("a Mac that never reported inventory has no fresh evidence")
	}
	reported := detected.Add(-2 * time.Hour)
	if !(OpenFinding{LastReportedAt: &reported}).Stale(detected, time.Hour) || (OpenFinding{LastReportedAt: &reported}).Stale(detected, 3*time.Hour) {
		t.Fatal("staleness does not follow the stopped-reporting threshold")
	}
}
