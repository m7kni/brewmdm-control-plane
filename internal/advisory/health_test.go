package advisory

import (
	"testing"
	"time"
)

func TestProviderFailingPast36HoursIsStale(t *testing.T) {
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)
	boundary := now.Add(-ProviderStaleAfter)
	old := boundary.Add(-time.Second)
	for _, test := range []struct {
		name     string
		item     ProviderHealth
		enabled  bool
		state    ProviderState
		failures int64
		want     ProviderHealthStatus
	}{
		{"disabled", ProviderHealth{LastSuccessAt: &old}, false, ProviderDisabled, 0, ProviderIntentionallyDisabled},
		{"failed", ProviderHealth{LastSuccessAt: &recent}, true, ProviderUnavailable, 1, ProviderFailing},
		{"failed at threshold", ProviderHealth{LastSuccessAt: &boundary}, true, ProviderUnavailable, 1, ProviderFailing},
		{"failed beyond threshold", ProviderHealth{LastAttemptAt: &recent, LastSuccessAt: &old}, true, ProviderUnavailable, 2, ProviderStale},
		{"never succeeded", ProviderHealth{LastAttemptAt: &recent}, true, ProviderUnavailable, 2, ProviderFailing},
		{"stale", ProviderHealth{LastSuccessAt: &old}, true, ProviderAvailable, 0, ProviderStale},
		{"healthy", ProviderHealth{LastSuccessAt: &recent}, true, ProviderAvailable, 0, ProviderHealthy},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := projectProviderHealth(test.item, test.enabled, test.state, test.failures, now)
			if got.Status != test.want || got.RemedyPath != "/software/vulnerabilities" {
				t.Fatalf("health = %#v, want %q", got, test.want)
			}
			if got.LastAttemptAt != test.item.LastAttemptAt || got.LastSuccessAt != test.item.LastSuccessAt {
				t.Fatalf("projection did not preserve the recorded timestamps")
			}
		})
	}
}
