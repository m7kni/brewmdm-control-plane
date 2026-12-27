package access

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A custom assignment allows an Owner or Admin (within the Admin's own grants
// and subject ceiling) to give an existing local person a custom role, while
// refusing self, protected targets, and directory-managed accounts (#253, #3336).
func TestCustomAssignmentEnforcesActorAndSubjectCeilings(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	roleID := f.customRole("Fleet reader", string(authz.FleetRead))
	if !slices.Contains(authz.Capabilities(authz.Admin), authz.AccessMutate) {
		t.Fatal("the Admin preset no longer holds access.mutate: the actor below does not reach the service check")
	}
	unchanged := func(name, userID, wantRole string) {
		t.Helper()
		if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND COALESCE(role,'')=$2 AND custom_role_id IS NULL`, userID, wantRole); n != 1 {
			t.Errorf("%s: the subject's role changed", name)
		}
		if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, userID); n != 0 {
			t.Errorf("%s: a refusal audited %d facts", name, n)
		}
	}

	t.Run("an Admin changing an Operator to a held custom role", func(t *testing.T) {
		admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
		subject := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
		if err := assignChoice(f.ctx, t, f.service, admin, subject.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); err != nil {
			t.Fatalf("Admin change of Operator = %v", err)
		}
		if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='custom' AND custom_role_id=$2 AND role_source='local'`, subject.UserID, roleID); n != 1 {
			t.Error("Admin change did not store the custom role")
		}
	})

	t.Run("an Admin changing an Admin or Owner", func(t *testing.T) {
		admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
		otherAdmin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
		if err := assignChoice(f.ctx, t, f.service, admin, otherAdmin.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); err != nil {
			t.Fatalf("Admin change of Admin = %v", err)
		}
		if got := displayed(f.ctx, t, f.service, otherAdmin.UserID); len(got.Assignments) != 1 || got.Assignments[0].CustomRoleID != roleID {
			t.Fatalf("replacement custom role: %+v", got)
		}
		if err := assignChoice(f.ctx, t, f.service, admin, f.owner.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Admin change of Owner = %v, want forbidden", err)
		}
		unchanged("owner", f.owner.UserID, "owner")
	})

	t.Run("an Operator lacking access.mutate", func(t *testing.T) {
		operator := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
		subject := seedLifecycleSession(f.ctx, t, f.h, authz.Auditor)
		if err := assignChoice(f.ctx, t, f.service, operator, subject.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Operator change = %v, want forbidden", err)
		}
		unchanged("operator", subject.UserID, "auditor")
	})

	t.Run("an Owner changing itself", func(t *testing.T) {
		if err := assignChoice(f.ctx, t, f.service, f.owner, f.owner.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("self change = %v, want forbidden", err)
		}
		unchanged("self", f.owner.UserID, "owner")
	})

	t.Run("a SCIM-managed person", func(t *testing.T) {
		managed, err := f.preassign(f.owner, "managed-subject", authz.Operator, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.AdminPool().Exec(f.ctx, `INSERT INTO scim_identities (id, connection_id, oidc_issuer, oidc_subject, external_id, user_name, user_id, oidc_identity_id, active, created_at, updated_at) SELECT gen_random_uuid(), connection_id, issuer, subject, 'managed-subject', 'managed', user_id, id, true, clock_timestamp(), clock_timestamp() FROM oidc_identities WHERE user_id=$1`, managed.UserID); err != nil {
			t.Fatal(err)
		}
		auditBefore := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, managed.UserID)
		if err := assignChoice(f.ctx, t, f.service, f.owner, managed.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrConflict) {
			t.Fatalf("SCIM-managed change = %v, want conflict", err)
		}
		if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='operator' AND custom_role_id IS NULL`, managed.UserID); n != 1 {
			t.Error("a SCIM-managed person's role changed")
		}
		if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, managed.UserID); n != auditBefore {
			t.Error("a refusal wrote an audit fact")
		}
	})

	t.Run("the last Owner, by the Owner it has just demoted", func(t *testing.T) {
		other := seedLifecycleSession(f.ctx, t, f.h, authz.Owner)
		if err := assignChoice(f.ctx, t, f.service, f.owner, other.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); err != nil {
			t.Fatalf("Owner change of another Owner = %v", err)
		}
		if err := assignChoice(f.ctx, t, f.service, other, f.owner.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("last Owner change = %v, want forbidden", err)
		}
		unchanged("last owner", f.owner.UserID, "owner")
	})

	t.Run("the reserved emergency Owner", func(t *testing.T) {
		protectedID, identityID := uuid.New(), uuid.New()
		if _, err := f.h.AdminPool().Exec(f.ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id) INSERT INTO access_assignments(user_id,role,role_source,limited) SELECT id,'owner','emergency',false FROM person`, protectedID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.AdminPool().Exec(f.ctx, `
WITH identity AS (
    INSERT INTO oidc_identities (id, connection_id, issuer, subject, user_id)
    SELECT $1, id, issuer, 'break-glass-subject', $2 FROM oidc_connections WHERE state='active' RETURNING connection_id
) INSERT INTO oidc_emergency_selectors (connection_id, subject, claim_name, generation, protected_user_id, protected_identity_id, updated_at)
SELECT connection_id, 'break-glass-subject', 'emergency', 1, $2, $1, clock_timestamp() FROM identity`, identityID, protectedID); err != nil {
			t.Fatal(err)
		}
		if err := assignChoice(f.ctx, t, f.service, f.owner, protectedID.String(), RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrConflict) {
			t.Fatalf("emergency Owner change = %v, want conflict", err)
		}
		if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='owner' AND custom_role_id IS NULL AND role_source='emergency'`, protectedID); n != 1 {
			t.Error("the reserved emergency Owner changed")
		}
		if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, protectedID); n != 0 {
			t.Errorf("a refusal audited %d facts", n)
		}
	})

	// The same actor and role do succeed for an ordinary local person, so the
	// refusals above are the checks and not a broken fixture.
	t.Run("an Owner changing an ordinary local person", func(t *testing.T) {
		subject := seedLocalSession(f.ctx, t, f.h, authz.Operator)
		if err := assignChoice(f.ctx, t, f.service, f.owner, subject.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); err != nil {
			t.Fatalf("Owner change = %v", err)
		}
		if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='custom' AND custom_role_id=$2 AND role_source='local'`, subject.UserID, roleID); n != 1 {
			t.Error("the ordinary change did not store the custom role")
		}
		if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, subject.UserID); n != 1 {
			t.Errorf("audit facts = %d, want one", n)
		}
	})
}
