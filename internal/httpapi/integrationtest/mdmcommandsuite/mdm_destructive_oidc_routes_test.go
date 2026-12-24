package mdmcommandsuite

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

const destructiveLockBody = `{"command":"DeviceLock","confirmation":"LOCK ` + destructiveEnrolment + `"}`

// newDestructiveOIDCRouteFixture signs the fixture's user in a day ago, so the
// session is not fresh.
func newDestructiveOIDCRouteFixture(t *testing.T, role string) (destructiveRouteFixture, string, string) {
	t.Helper()
	f := newDestructiveRouteFixture(t, role)
	connection, identity := oidcSessions(t, f.h, f.user, 24*time.Hour)
	return f, connection, identity
}

// Owner and Admin queue Lock with no freshness requirement (#1550). Operator
// and Auditor lack the capability.
func TestMDMDestructiveRouteAdmitsLiveOIDCSessions(t *testing.T) {
	t.Parallel()
	for role, want := range map[string]int{"owner": 202, "admin": 202, "operator": 403, "auditor": 403} {
		t.Run(role, func(t *testing.T) {
			f, _, _ := newDestructiveOIDCRouteFixture(t, role)
			response := f.post(t, destructiveBrowserLockBody, "destructive-oidc-"+uuid.NewString())
			if response.Code != want {
				t.Fatalf("OIDC %s Lock = %d %s; want %d", role, response.Code, response.Body, want)
			}
			if want != 202 {
				if f.commands(t) != 0 {
					t.Fatal("refused OIDC role queued a command")
				}
				return
			}
			var receipt destructive.Receipt
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.State != "queued" || receipt.Command != "DeviceLock" || f.commands(t) != 1 {
				t.Fatalf("receipt=%s err=%v", response.Body, err)
			}
		})
	}
}

// Lock needs a live session, an active identity and an active connection; the
// session lookup refuses each before the service sees it, and no command is
// left behind.
func TestMDMDestructiveRouteRefusesDeadOIDCAuthority(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		sql  string
		arg  func(user, connection, identity string) string
		want int
	}{
		{"revoked session", `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`, func(user, _, _ string) string { return user }, 401},
		{"inactive identity", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, func(_, _, identity string) string { return identity }, 401},
		{"disabled connection", `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, func(_, connection, _ string) string { return connection }, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, connection, identity := newDestructiveOIDCRouteFixture(t, "admin")
			if _, err := f.h.MigrationPool().Exec(t.Context(), tc.sql, tc.arg(f.user, connection, identity)); err != nil {
				t.Fatal(err)
			}
			if response := f.post(t, destructiveBrowserLockBody, "destructive-oidc-dead-"+uuid.NewString()); response.Code != tc.want {
				t.Fatalf("%s = %d %s; want %d", tc.name, response.Code, response.Body, tc.want)
			}
			if f.commands(t) != 0 {
				t.Fatalf("%s queued a command", tc.name)
			}
		})
	}
}
