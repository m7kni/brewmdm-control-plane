package scim

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// A SCIM write verified under one credential can queue behind the Owner lock
// while that credential is rotated or its namespace is replaced (#1667). After
// the wait every write re-reads its own credential and is refused when it is no
// longer the active one of the active connection.

type queuedWrite struct {
	name string
	run  func(d *directory, existing User) error
}

func queuedWrites() []queuedWrite {
	return []queuedWrite{
		{"create user", func(d *directory, _ User) error {
			_, err := d.upsert("queued-subject")
			return err
		}},
		{"adopt a locally assigned user", func(d *directory, _ User) error {
			_, err := d.upsert("assigned-subject")
			return err
		}},
		{"deactivate user", func(d *directory, existing User) error {
			return d.svc.DeactivateUser(d.ctx, d.actor, existing.ID)
		}},
		{"replace group", func(d *directory, _ User) error {
			_, err := d.svc.ReplaceGroup(d.ctx, d.actor, Group{ID: "operators", DisplayName: "renamed"})
			return err
		}},
		{"delete group", func(d *directory, _ User) error {
			return d.svc.DeleteGroup(d.ctx, d.actor, "operators")
		}},
	}
}

func (d *directory) directoryState() string {
	d.t.Helper()
	var state string
	d.row(`SELECT (SELECT COALESCE(jsonb_agg(to_jsonb(u) ORDER BY u.id),'[]') FROM users u)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.id),'[]') FROM oidc_identities i)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]') FROM scim_identities s)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(g) ORDER BY g.connection_id,g.external_group_id),'[]') FROM scim_groups g)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY m.connection_id,m.external_group_id,m.scim_identity_id),'[]') FROM scim_group_memberships m)::text
		|| (SELECT count(*) FROM sessions WHERE revoked_at IS NULL)::text
		|| (SELECT count(*) FROM scim_provisioning_audit_events)::text
		|| (SELECT count(*) FROM audit_events)::text`, &state)
	return state
}

func TestSCIMWritesQueuedBehindARotationOrReplacementAreRefused(t *testing.T) {
	t.Parallel()
	invalidations := []struct {
		name  string
		apply func(d *directory, tx pgx.Tx) error
	}{
		{"rotation", func(d *directory, tx pgx.Tx) error {
			if _, err := tx.Exec(d.ctx, "UPDATE scim_bearer_credentials SET state='retired',retired_at=clock_timestamp() WHERE state='active'"); err != nil {
				return err
			}
			_, err := tx.Exec(d.ctx, "INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at,connection_id) VALUES ($1,sha256('rotated'),'active',clock_timestamp(),$2)", uuid.New(), d.connection)
			return err
		}},
		{"namespace replacement", func(d *directory, tx pgx.Tx) error {
			// The credential row itself stays active: the connection decides.
			return d.replaceNamespaceIn(tx)
		}},
	}
	for _, invalidation := range invalidations {
		for _, write := range queuedWrites() {
			t.Run(invalidation.name+"/"+write.name, func(t *testing.T) {
				d := newDirectory(t)
				d.mapping("operators", "operator")
				existing := d.mustUpsert("existing-subject")
				d.members("operators", existing.ID)
				d.session(d.userOf(existing.ID))
				holder, err := d.h.ApplicationPool().Begin(d.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = holder.Rollback(context.WithoutCancel(d.ctx)) }()
				if err := auth.AcquireOwnerInvariantLock(d.ctx, holder); err != nil {
					t.Fatal(err)
				}
				result := make(chan error, 1)
				go func() { result <- write.run(d, existing) }()
				waitForLockWaiters(d.ctx, t, d.h, "pg_advisory_xact_lock", 1)
				if err := invalidation.apply(d, holder); err != nil {
					t.Fatal(err)
				}
				// The subject is assigned locally in whichever namespace is now
				// active, so a stale principal would have something to take over.
				assigned := uuid.New()
				if _, err := holder.Exec(d.ctx, "WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id) INSERT INTO access_assignments(user_id,role,role_source,limited) SELECT id,'admin','local',false FROM person", assigned); err != nil {
					t.Fatal(err)
				}
				if _, err := holder.Exec(d.ctx, "INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) SELECT id,issuer,'assigned-subject',$1 FROM oidc_connections WHERE state='active'", assigned); err != nil {
					t.Fatal(err)
				}
				if err := holder.Commit(d.ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case err = <-result:
				case <-time.After(30 * time.Second):
					t.Fatal("the queued write did not finish")
				}
				if !errors.Is(err, ErrForbidden) {
					t.Fatalf("queued write = %v, want ErrForbidden", err)
				}
				if role, _, state := d.role(assigned); role == nil || *role != "admin" || state != "active" {
					t.Fatal("a stale principal changed the locally assigned user")
				}
				// Nothing else moves: the same writes are refused again, unchanged.
				before := d.directoryState()
				if err := write.run(d, existing); !errors.Is(err, ErrForbidden) {
					t.Fatalf("a stale principal's later write = %v, want ErrForbidden", err)
				}
				if d.directoryState() != before {
					t.Fatal("a refused write changed the directory")
				}
				if d.count("SELECT count(*) FROM scim_identities WHERE external_id IN ('queued-subject','assigned-subject')") != 0 ||
					d.count("SELECT count(*) FROM scim_identities WHERE id=$1 AND active", existing.ID) != 1 ||
					d.count("SELECT count(*) FROM scim_group_memberships WHERE scim_identity_id=$1", existing.ID) != 1 ||
					d.count("SELECT count(*) FROM scim_groups WHERE display_name='operators'") != 1 {
					t.Fatal("a stale principal's queued write took effect")
				}
			})
		}
	}
}

// TestUpgradePlanProjectionAndUnequalConflict verifies the pure projection
// extracted before ErrLastOwner: a protected Owner is surfaced rather than
// omitted, Admin > Operator > Auditor precedence holds, equal-role winning
// mappings union their scopes, and a mapping shared by a limited directory
// Operator and an unrestricted member must be split and rejects any unequal
// scope assignment.
func TestUpgradePlanProjectionAndUnequalConflict(t *testing.T) {
	t.Parallel()
	conn := uuid.New()
	groupLab := uuid.New()
	groupOffice := uuid.New()

	adminKey := MappingKey{ConnectionID: conn, ExternalGroupID: "dir-admins"}
	sharedOpKey := MappingKey{ConnectionID: conn, ExternalGroupID: "dir-ops-shared"}
	labOpKey := MappingKey{ConnectionID: conn, ExternalGroupID: "dir-ops-lab"}
	officeOpKey := MappingKey{ConnectionID: conn, ExternalGroupID: "dir-ops-office"}
	auditorKey := MappingKey{ConnectionID: conn, ExternalGroupID: "dir-auditors"}

	mappings := []DirectoryGroupMatch{
		{Key: adminKey, Role: RoleAdmin},
		{Key: sharedOpKey, Role: RoleOperator},
		{Key: labOpKey, Role: RoleOperator},
		{Key: officeOpKey, Role: RoleOperator},
		{Key: auditorKey, Role: RoleAuditor},
	}

	scimSource := "scim"
	localSource := "local"
	roleAdmin := "admin"
	roleOperator := "operator"
	roleOwner := "owner"

	limitedAdminID := uuid.New()
	limitedOpID := uuid.New()
	unrestrictedOpID := uuid.New()
	unionOpID := uuid.New()
	labOnlyOpID := uuid.New()
	officeOnlyOpID := uuid.New()
	ownerMemberID := uuid.New()

	// 1. The mapping preview refuses protected Owners with ErrLastOwner,
	// while the pure projection keeps every member visible.
	rawProjection := []directoryMember{
		{User: ownerMemberID, Current: []directoryAssignment{{Role: RoleAdmin, Source: "local"}, {Role: ProvisionedRole(roleOwner), Source: "local"}}, Active: true, Enabled: true, Matches: []directoryMapping{{Group: "operators"}}},
		{User: limitedOpID, Current: []directoryAssignment{{Role: RoleOperator, Source: "scim"}}, Active: true, Enabled: true, Matches: []directoryMapping{{Group: "operators"}, {Group: "admins", directoryAssignment: directoryAssignment{Role: RoleAdmin}}}},
	}
	if _, err := projectMappingChanges(rawProjection, "operators", GroupMappingChoice{Role: RoleOperator}); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("mapping preview with protected Owner = %v, want ErrLastOwner", err)
	}

	// 2. Evaluate a mapping with a limited Admin, a limited directory Operator,
	// an unrestricted Operator in the same mapping, an equal-role union Operator
	// across two separate Operator mappings (plus a lower-precedence Auditor
	// mapping that must not affect their winning scope), and a protected Owner.
	members := []DirectoryMemberScopeInput{
		{
			UserID:      limitedAdminID,
			CurrentRole: &roleAdmin,
			RoleSource:  &scimSource,
			Limited:     true,
			GroupIDs:    []uuid.UUID{groupLab},
			Matches:     []DirectoryGroupMatch{{Key: adminKey, Role: RoleAdmin}, {Key: sharedOpKey, Role: RoleOperator}},
		},
		{
			UserID:      limitedOpID,
			CurrentRole: &roleOperator,
			RoleSource:  &scimSource,
			Limited:     true,
			GroupIDs:    []uuid.UUID{groupLab},
			Matches:     []DirectoryGroupMatch{{Key: sharedOpKey, Role: RoleOperator}, {Key: auditorKey, Role: RoleAuditor}},
		},
		{
			UserID:      unrestrictedOpID,
			CurrentRole: &roleOperator,
			RoleSource:  &scimSource,
			Limited:     false,
			Matches:     []DirectoryGroupMatch{{Key: sharedOpKey, Role: RoleOperator}},
		},
		{
			UserID:      unionOpID,
			CurrentRole: &roleOperator,
			RoleSource:  &scimSource,
			Limited:     true,
			GroupIDs:    []uuid.UUID{groupLab, groupOffice},
			Matches:     []DirectoryGroupMatch{{Key: labOpKey, Role: RoleOperator}, {Key: officeOpKey, Role: RoleOperator}, {Key: auditorKey, Role: RoleAuditor}},
		},
		{
			UserID:      labOnlyOpID,
			CurrentRole: &roleOperator,
			RoleSource:  &scimSource,
			Limited:     true,
			GroupIDs:    []uuid.UUID{groupLab},
			Matches:     []DirectoryGroupMatch{{Key: labOpKey, Role: RoleOperator}},
		},
		{
			UserID:      officeOnlyOpID,
			CurrentRole: &roleOperator,
			RoleSource:  &scimSource,
			Limited:     true,
			GroupIDs:    []uuid.UUID{groupOffice},
			Matches:     []DirectoryGroupMatch{{Key: officeOpKey, Role: RoleOperator}},
		},
		{
			UserID:      ownerMemberID,
			CurrentRole: &roleOwner,
			RoleSource:  &localSource,
			Limited:     false,
			Matches:     []DirectoryGroupMatch{{Key: auditorKey, Role: RoleAuditor}},
		},
	}

	eval := EvaluateDirectoryScopes(mappings, members, nil)
	if len(eval.ProtectedOwnerMemberIDs) != 1 || eval.ProtectedOwnerMemberIDs[0] != ownerMemberID {
		t.Fatalf("protected owner blockers = %v, want [%s]", eval.ProtectedOwnerMemberIDs, ownerMemberID)
	}
	if eval.Members[limitedAdminID].WinningRole != RoleAdmin {
		t.Fatalf("limited Admin winning role = %q, want admin (Admin > Operator precedence)", eval.Members[limitedAdminID].WinningRole)
	}
	if eval.Members[unionOpID].WinningRole != RoleOperator || len(eval.Members[unionOpID].WinningKeys) != 2 {
		t.Fatalf("union Operator winning projection = %+v, want 2 winning Operator mappings", eval.Members[unionOpID])
	}
	if !eval.Members[unionOpID].Equal {
		t.Fatalf("equal-role union Operator should be satisfiable: %+v", eval.Members[unionOpID])
	}
	sharedAssessment := eval.Mappings[sharedOpKey]
	if !sharedAssessment.NeedsDecision || !sharedAssessment.MustSplit {
		t.Fatalf("shared Operator mapping assessment = %+v, want NeedsDecision=true MustSplit=true", sharedAssessment)
	}
	if len(sharedAssessment.SplitReasons) != 1 || sharedAssessment.SplitReasons[0] != SplitReasonUnrestrictedMember {
		t.Fatalf("shared Operator split reasons = %v, want [%s]", sharedAssessment.SplitReasons, SplitReasonUnrestrictedMember)
	}
	if eval.Mappings[auditorKey].NeedsDecision {
		t.Fatalf("unaffected lower-precedence Auditor mapping should not require a decision in A")
	}

	// Both candidate scopes for the conflicting shared mapping produce an
	// unequal result for at least one member (widening limitedOpID or narrowing
	// unrestrictedOpID).
	for name, sharedScope := range map[string]MappingScope{
		"fleet widens limited member":    {Limited: false},
		"limited narrows fleet member":   {Limited: true, GroupIDs: []uuid.UUID{groupLab}},
		"empty narrows unrestricted too": {Limited: true, GroupIDs: []uuid.UUID{}},
	} {
		proposed := map[MappingKey]MappingScope{
			adminKey:    {Limited: false},
			sharedOpKey: sharedScope,
			labOpKey:    {Limited: true, GroupIDs: []uuid.UUID{groupLab}},
			officeOpKey: {Limited: true, GroupIDs: []uuid.UUID{groupOffice}},
		}
		check := EvaluateDirectoryScopes(mappings, members, proposed)
		if len(check.UnequalMemberIDs) == 0 || check.Members[unrestrictedOpID].Equal == sharedScope.Limited ||
			check.Members[limitedOpID].Equal != (sharedScope.Limited && len(sharedScope.GroupIDs) == 1) {
			t.Fatalf("%s: wrong members changed: %v", name, check.UnequalMemberIDs)
		}
	}
}
