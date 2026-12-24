package servicecert

import (
	"testing"
	"time"
)

// A ten-year reported certificate must not overflow time.Duration when the
// window share is applied: the projected renewal falls inside the lifetime,
// at the same point the SQL sweep computes (33% before not-after).
func TestRenewalTimesTenYearCertificateDoesNotOverflow(t *testing.T) {
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.Add(3650 * 24 * time.Hour)
	policy := renewalPolicy{windowPercent: 33}
	due, expires := policy.renewalTimes(notBefore, 3650, 3650, &notBefore, &notAfter)
	if !expires.Equal(notAfter) {
		t.Fatalf("expires = %s, want %s", expires, notAfter)
	}
	want := notAfter.Add(-notAfter.Sub(notBefore) / 100 * 33)
	if !due.Before(expires) || due.Sub(want).Abs() > time.Second {
		t.Fatalf("due = %s, want about %s (before expiry %s)", due, want, expires)
	}
}
