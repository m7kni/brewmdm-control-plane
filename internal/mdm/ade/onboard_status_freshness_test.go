package ade

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The ADE status read is fresh-session gated like every onboarding
// operation: once the session's fresh authentication passes the freshness
// window, Status refuses. A console banner polling it would lose the ADE
// warning a few minutes after sign-in (BMC-0180 review M2 evidence).
func TestOnboardingStatusRequiresFreshSession(t *testing.T) {
	f := newOnboardFixture(t)
	if _, err := f.service.Status(t.Context(), f.owner); err != nil {
		t.Fatalf("fresh owner status: %v", err)
	}
	if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE sessions SET fresh_at=clock_timestamp()-($1 * interval '1 second') WHERE id=$2`, authz.FreshnessWindow.Seconds()+1, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Status(t.Context(), f.owner); !errors.Is(err, ErrOnboardingForbidden) {
		t.Fatalf("stale-session status err=%v, want ErrOnboardingForbidden", err)
	}
}
