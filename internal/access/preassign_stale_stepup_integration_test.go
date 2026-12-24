package access

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A session whose step-up proof has aged out cannot preassign, whether the
// caller is the Owner assigning a preset or an Admin assigning a custom role,
// and nothing is written. The same session assigns once the proof is fresh
// again, so the refusal is the staleness and not the role (#3336).
func TestPreassignRefusesASessionWithStaleStepUp(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	roleID := f.customRole("Fleet reader", string(authz.FleetRead))
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	age := func(userID, interval string) {
		t.Helper()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - $2::interval WHERE user_id = $1`, userID, interval); err != nil {
			t.Fatal(err)
		}
	}
	users := f.count(`SELECT count(*) FROM users`)
	age(f.owner.UserID, "1 day")
	age(admin.UserID, "1 day")
	if _, err := f.preassign(f.owner, "stale-owner", authz.Auditor, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stale Owner preset Preassign = %v, want forbidden", err)
	}
	if _, err := f.preassign(admin, "stale-admin", "", roleID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stale Admin custom Preassign = %v, want forbidden", err)
	}
	if n := f.count(`SELECT count(*) FROM users`); n != users {
		t.Fatalf("a stale-proof assignment wrote %d users", n-users)
	}
	age(f.owner.UserID, "0 seconds")
	age(admin.UserID, "0 seconds")
	if got, err := f.preassign(f.owner, "fresh-owner", authz.Auditor, ""); err != nil || !got.Created {
		t.Fatalf("fresh Owner preset Preassign = %+v, %v", got, err)
	}
	if got, err := f.preassign(admin, "fresh-admin", "", roleID); err != nil || !got.Created {
		t.Fatalf("fresh Admin custom Preassign = %+v, %v", got, err)
	}
}
