package retention

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

// A retention write needs a session of the identity provider and nothing else
// (#1668). The same session without its identity neither reads nor writes, and
// that refusal leaves the policy alone.
func TestRuntimeRetentionNeedsAnIdentityProviderSession(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newRuntimeRaceFixture(t)
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, f.user, role); err != nil {
				t.Fatal(err)
			}
			var identity uuid.UUID
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT oidc_identity_id FROM sessions WHERE id=$1`, f.session).Scan(&identity); err != nil {
				t.Fatal(err)
			}
			revision := func() (current int64) {
				t.Helper()
				if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revision FROM retention_runtime_policy`).Scan(&current); err != nil {
					t.Fatal(err)
				}
				return current
			}
			service := NewRuntimePolicyService(f.h.ApplicationPool(), &recordingRuntimePolicyAppender{})
			bindRuntimeSession(f.ctx, t, f.h, f.session, uuid.Nil)
			if _, err := service.ReadForOwner(f.ctx, f.user.String(), f.session.String()); !errors.Is(err, ErrRuntimePolicyForbidden) {
				t.Fatalf("read without an identity: %v, want refusal", err)
			}
			if _, err := service.Update(f.ctx, f.request); !errors.Is(err, ErrRuntimePolicyForbidden) || revision() != 1 {
				t.Fatalf("update without an identity: %v at revision %d, want refusal at 1", err, revision())
			}
			bindRuntimeSession(f.ctx, t, f.h, f.session, identity)
			if _, err := service.ReadForOwner(f.ctx, f.user.String(), f.session.String()); err != nil {
				t.Fatalf("read with an identity: %v", err)
			}
			if _, err := service.Update(f.ctx, f.request); err != nil || revision() != 2 {
				t.Fatalf("update with an identity: %v at revision %d, want success at 2", err, revision())
			}
		})
	}
}
