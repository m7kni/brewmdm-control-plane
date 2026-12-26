package access

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A local-only Owner still counts as an active Owner, but it cannot take the
// last OIDC Owner away (#1668): only an OIDC Owner changes an Owner, nobody
// changes itself, and so an OIDC Owner always remains. The same Owner may demote
// that one once it signs in through the provider.
func TestLastOIDCOwnerSurvivesALocalOnlyOwner(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	local := seedLocalSession(f.ctx, t, f.h, authz.Owner)
	usable := func() int {
		return f.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id JOIN oidc_identities i ON i.user_id=u.id AND i.state='active' WHERE u.id=$1 AND a.role='owner' AND u.state='active'`, f.owner.UserID)
	}
	for _, change := range []struct {
		action string
		role   authz.Role
	}{{replaceAssignments, authz.Admin}, {Disable, ""}, {Remove, ""}} {
		for name, actor := range map[string]auth.Session{"itself": f.owner, "a local-only Owner": local} {
			if err := applyTestAction(t, f.service, f.ctx, actor, f.owner.UserID, change.action, change.role); !errors.Is(err, ErrForbidden) || usable() != 1 {
				t.Fatalf("%s of the last OIDC Owner by %s = %v, usable %d", change.action, name, err, usable())
			}
		}
	}
	// The OIDC Owner may demote the local-only one, and remains.
	if err := assignChoice(t, f.service, f.ctx, f.owner, local.UserID, RoleChoice{Role: authz.Admin, Scope: Scope{Kind: "fleet"}}); err != nil || usable() != 1 {
		t.Fatalf("demotion of the local-only Owner = %v, usable %d", err, usable())
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role = 'owner' WHERE user_id = $1`, uuid.MustParse(local.UserID)); err != nil {
		t.Fatal(err)
	}
	bindIdentity(f.ctx, t, f.h, local)
	if err := assignChoice(t, f.service, f.ctx, local, f.owner.UserID, RoleChoice{Role: authz.Admin, Scope: Scope{Kind: "fleet"}}); err != nil || usable() != 0 {
		t.Fatalf("demotion by the same Owner with an identity = %v, usable %d: the refusals above prove nothing", err, usable())
	}
}
