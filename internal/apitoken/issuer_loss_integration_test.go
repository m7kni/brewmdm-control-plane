package apitoken_test

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func seedCustomRoleWithCapabilities(t *testing.T, c *oidcCustody, creator uuid.UUID, name string, capabilities ...authz.Capability) uuid.UUID {
	t.Helper()
	roleID := uuid.New()
	c.exec(`INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, $2, 1, $3, clock_timestamp(), $3, clock_timestamp())`, roleID, name, creator)
	for _, capability := range capabilities {
		c.exec(`INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, roleID, string(capability))
	}
	return roleID
}

func seedGroupWithEndpoint(t *testing.T, c *oidcCustody, creator uuid.UUID, name string) (groupID, endpointID uuid.UUID) {
	t.Helper()
	groupID = uuid.New()
	endpointID = uuid.New()
	if err := storepkg.WithTx(context.Background(), c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{
				`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`,
				[]any{endpointID, "mac-" + endpointID.String()[:8], creator},
			},
			{
				`INSERT INTO device_groups(id,name,description,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,'issuer lifecycle group',1,$3,clock_timestamp(),clock_timestamp())`,
				[]any{groupID, name, creator},
			},
			{
				`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,description_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,'issuer lifecycle group',sha256('members'),$3,clock_timestamp())`,
				[]any{groupID, name, creator},
			},
			{
				`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`,
				[]any{groupID, endpointID},
			},
		} {
			if _, err := tx.Exec(context.Background(), stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seedGroupWithEndpoint(%s): %v", name, err)
	}
	return groupID, endpointID
}

func admitAgentSession(ctx context.Context, t *testing.T, service *apitoken.Service, secret, route string, capability authz.Capability) (context.Context, auth.Session, apitoken.Actor) {
	t.Helper()
	actor, err := service.AdmitAgent(ctx, secret, route)
	if err != nil {
		t.Fatalf("AdmitAgent(%s): %v", route, err)
	}
	session := auth.Session{
		UserID: actor.MintedByUserID,
		AgentGrant: &auth.AgentGrant{
			TokenID:    uuid.MustParse(actor.TokenID),
			UseID:      actor.UseID,
			Capability: capability,
		},
	}
	return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), actor.UseID), session, actor
}

func (c *oidcCustody) assign(ctx context.Context, session auth.Session, user uuid.UUID, choice access.RoleChoice) error {
	var current access.AssignmentProjection
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		current, err = access.ReadAssignments(ctx, tx, user.String())
		return err
	}); err != nil {
		return err
	}
	if choice.Scope.Kind == "" {
		choice.Scope.Kind = "fleet"
	}
	_, err := access.NewService(c.pool, audit.NewPostgresAppender()).SetAssignments(ctx, session, user.String(), access.AssignmentSet{ExpectedVersion: current.Version, Assignments: []access.RoleChoice{choice}})
	return err
}

// First failing test + AC5: move the issuer of a read token to a custom role
// that keeps the same read capability (read succeeds while configuration and
// agent tokens revoke), then remove the last matching capability (API read
// token is revoked and stays unusable even after a later promotion). Also
// verify loss of fleet-wide scope revokes legacy read tokens.
func TestReadTokenFollowsCustomRoleAndScopeLoss(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	owner := c.minter(authz.Owner, 0)
	issuer := c.minter(authz.Admin, 0)

	fleetRead := mintAdmission(ctx, t, service, issuer.session, apitoken.FleetRead)
	policyRead := mintAdmission(ctx, t, service, issuer.session, apitoken.PolicyRead)
	exportToken := mintAdmission(ctx, t, service, issuer.session, apitoken.FleetConfigExport)
	agentToken := mintAdmission(ctx, t, service, issuer.session, apitoken.AgentOperations)

	readRole := seedCustomRoleWithCapabilities(t, c, owner.user, "Fleet Readers", authz.FleetRead)
	auditOnlyRole := seedCustomRoleWithCapabilities(t, c, owner.user, "Audit Only", authz.AuditRead)

	// Moving to a custom role that keeps fleet.read preserves fleet:read while
	// revoking policy:read, fleet-config:export and agent:operations.
	if err := c.assign(ctx, owner.session, issuer.user, access.RoleChoice{CustomRoleID: readRole.String()}); err != nil {
		t.Fatalf("ChangeToCustomRole(readRole): %v", err)
	}
	admitted, err := service.AdmitRead(ctx, fleetRead.Secret, apitoken.FleetRead, "GET /api/v1/devices")
	if err != nil {
		t.Fatalf("fleet:read after custom role keeping fleet.read: %v", err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return auth.RequireReadGrant(ctx, tx, auth.Session{
			UserID: admitted.MintedByUserID,
			ReadGrant: &auth.ReadGrant{
				TokenID:    uuid.MustParse(admitted.TokenID),
				UseID:      admitted.UseID,
				Scope:      string(apitoken.FleetRead),
				Capability: authz.FleetRead,
			},
		}, authz.FleetRead)
	}); err != nil {
		t.Fatalf("RequireReadGrant after custom role keeping fleet.read: %v", err)
	}
	if live, err := service.LiveReadScopes(ctx, fleetRead.Secret); err != nil || !slices.Equal(live, []apitoken.Scope{apitoken.FleetRead}) {
		t.Fatalf("LiveReadScopes = %v (%v), want [fleet:read]", live, err)
	}
	if _, err := service.AdmitRead(ctx, policyRead.Secret, apitoken.PolicyRead, "GET /api/v1/devices/x/effective-policy"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("policy:read after losing policy.read = %v, want ErrUnauthorized (revoked)", err)
	}
	if _, err := service.Authorize(ctx, exportToken.Secret, apitoken.FleetConfigExport); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("fleet-config:export after custom role = %v, want ErrUnauthorized (revoked)", err)
	}
	if _, err := service.AdmitAgent(ctx, agentToken.Secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("agent:operations after custom role = %v, want ErrUnauthorized (revoked)", err)
	}

	// Removing the last matching capability revokes fleet:read permanently.
	if err := c.assign(ctx, owner.session, issuer.user, access.RoleChoice{CustomRoleID: auditOnlyRole.String()}); err != nil {
		t.Fatalf("ChangeToCustomRole(auditOnlyRole): %v", err)
	}
	if c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NOT NULL`, fleetRead.Token.ID) != 1 {
		t.Fatal("fleet:read token was not revoked when its last matching capability was removed")
	}
	if _, err := service.AdmitRead(ctx, fleetRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("fleet:read after losing fleet.read = %v, want ErrUnauthorized", err)
	}

	// A later promotion back to Owner cannot revive the revoked token.
	if err := c.assign(ctx, owner.session, issuer.user, access.RoleChoice{Role: authz.Owner}); err != nil {
		t.Fatalf("Mutate(promote to Owner): %v", err)
	}
	if _, err := service.AdmitRead(ctx, fleetRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("fleet:read after promotion back to Owner = %v, want ErrUnauthorized", err)
	}

	// Loss of fleet-wide scope also revokes legacy read tokens, and clearing the
	// scope later does not revive them.
	scopedIssuer := c.minter(authz.Admin, 0)
	scopedRead := mintAdmission(ctx, t, service, scopedIssuer.session, apitoken.FleetRead)
	groupID, _ := seedGroupWithEndpoint(t, c, owner.user, "Scope Loss Group")
	if err := c.assign(ctx, owner.session, scopedIssuer.user, access.RoleChoice{Role: authz.Operator}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdmitRead(ctx, scopedRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); err != nil {
		t.Fatalf("fleet-wide Operator lost fleet:read: %v", err)
	}
	if err := c.assign(ctx, owner.session, scopedIssuer.user, access.RoleChoice{Role: authz.Operator, Scope: access.Scope{Kind: "groups", DeviceGroupIDs: []string{groupID.String()}}}); err != nil {
		t.Fatalf("limit Operator: %v", err)
	}
	if c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NOT NULL`, scopedRead.Token.ID) != 1 {
		t.Fatal("fleet:read token was not revoked when issuer became group-limited")
	}
	if err := c.assign(ctx, owner.session, scopedIssuer.user, access.RoleChoice{Role: authz.Operator}); err != nil {
		t.Fatalf("clear device group scope: %v", err)
	}
	if _, err := service.AdmitRead(ctx, scopedRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("fleet:read after clearing scope = %v, want ErrUnauthorized", err)
	}

	// Defense in depth: an unrevoked legacy read token whose issuer is directly
	// restricted in storage is refused at admission, domain recheck and discovery.
	directScoped := c.minter(authz.Admin, 0)
	directRead := mintAdmission(ctx, t, service, directScoped.session, apitoken.FleetRead)
	directActor, err := service.AdmitRead(ctx, directRead.Secret, apitoken.FleetRead, "GET /api/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	c.exec(`UPDATE access_assignments SET role='operator',limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, directScoped.user, owner.user)
	if _, err := service.AdmitRead(ctx, directRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("direct-scoped AdmitRead = %v, want ErrForbidden", err)
	}
	if live, err := service.LiveReadScopes(ctx, directRead.Secret); err != nil || len(live) != 0 {
		t.Fatalf("direct-scoped LiveReadScopes = %v (%v), want empty", live, err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return auth.RequireReadGrant(ctx, tx, auth.Session{
			UserID: directActor.MintedByUserID,
			ReadGrant: &auth.ReadGrant{
				TokenID:    uuid.MustParse(directActor.TokenID),
				UseID:      directActor.UseID,
				Scope:      string(apitoken.FleetRead),
				Capability: authz.FleetRead,
			},
		}, authz.FleetRead)
	}); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("direct-scoped RequireReadGrant = %v, want ErrSessionUnavailable", err)
	}
}

// AC1 + AC3: Owner <-> Admin transitions preserve full agent credentials and
// child credentials while dynamically enforcing Admin vs Owner rights on both
// direct requests and deferred work. Losing both roles or disablement revokes
// parent and children permanently; reinstatement cannot revive them.
func TestAgentCredentialSurvivesOwnerToAdminAndRechecksDeferredWork(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	accessSvc := access.NewService(c.pool, audit.NewPostgresAppender())
	actorOwner := c.minter(authz.Owner, 0)
	issuer := c.minter(authz.Owner, 0)
	targetOperator := c.minter(authz.Operator, 0)

	parent, err := service.Mint(ctx, issuer.session, apitoken.MintInput{
		Name:      "owner-agent",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations},
		ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Owner mint parent agent: %v", err)
	}
	secretsAgent, err := service.Mint(ctx, issuer.session, apitoken.MintInput{
		Name:      "owner-secrets-agent",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentDeviceSecrets},
		ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Owner mint secrets agent: %v", err)
	}
	enrolProfileAgent, err := service.Mint(ctx, issuer.session, apitoken.MintInput{
		Name:      "owner-enrol-profile-agent",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles},
		ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Owner mint enrolment-profile agent: %v", err)
	}

	// Parent agent mints a child credential for the same issuer.
	parentCtx, parentSession, _ := admitAgentSession(ctx, t, service, parent.Secret, "POST /api/v1/access/api-tokens", authz.AccessMutate)
	child, err := service.Mint(parentCtx, parentSession, apitoken.MintInput{
		Name:      "child-agent",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("parent agent mint child: %v", err)
	}

	// Record uses before the issuer loses structural Owner authority.
	policyUse, err := service.AdmitAgent(ctx, parent.Secret, "POST /api/v1/policy/activate")
	if err != nil {
		t.Fatalf("admit policy activation: %v", err)
	}
	structuralOwnerUse, err := service.AdmitAgent(ctx, parent.Secret, "POST /api/v1/devices/{deviceId}/revoke")
	if err != nil {
		t.Fatalf("admit structural Owner action: %v", err)
	}
	adminCapableUse, err := service.AdmitAgent(ctx, parent.Secret, "POST /api/v1/operations")
	if err != nil {
		t.Fatalf("admit Admin-capable action: %v", err)
	}

	// Move issuer from Owner to Admin under the issuer lifecycle lock.
	if err := c.assign(ctx, actorOwner.session, issuer.user, access.RoleChoice{Role: authz.Admin}); err != nil {
		t.Fatalf("demote Owner -> Admin: %v", err)
	}

	// Both administrative roles retain all explicit opt-ins.
	if c.count(`SELECT count(*) FROM api_tokens WHERE id=ANY($1::uuid[]) AND revoked_at IS NULL`, []uuid.UUID{uuid.MustParse(parent.Token.ID), uuid.MustParse(secretsAgent.Token.ID), uuid.MustParse(child.Token.ID)}) != 3 {
		t.Fatal("Owner -> Admin revoked an eligible agent or child credential")
	}
	if use, err := service.AdmitGrantedAgent(ctx, enrolProfileAgent.Secret, "POST /api/v1/mdm/enrolment-profiles", apitoken.AgentEnrolmentProfiles); err != nil || use.MintedByUserID != issuer.user.String() {
		t.Fatalf("Owner -> Admin enrolment grant: %+v, %v", use, err)
	}

	// Deferred delivery recheck after Owner -> Admin: Admin-capable work still
	// succeeds, while queued Owner-only work is refused.
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.RequireAgentUse(ctx, tx, adminCapableUse.UseID, authz.OperationsCreate, true); err != nil {
			t.Fatalf("deferred Admin-capable work after Owner -> Admin = %v, want nil", err)
		}
		if err := auth.RequireAgentUse(ctx, tx, policyUse.UseID, authz.PolicyActivate, true); err != nil {
			t.Fatalf("deferred policy.activate work after Owner -> Admin: %v", err)
		}
		if err := auth.RequireAgentUse(ctx, tx, structuralOwnerUse.UseID, "", true); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("deferred structural Owner work after Owner -> Admin = %v, want ErrSessionUnavailable", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Direct checks after Owner -> Admin: Admin agent cannot pass
	// RequireActorOwner, RequireAgentOwnerGrant, or Owner-only route operations,
	// and cannot change or grant Owner.
	adminAgentCtx, adminAgentSession, _ := admitAgentSession(ctx, t, service, parent.Secret, "PUT /api/v1/access/users/{userId}/assignments", authz.AccessMutate)
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		if err := auth.RequireActorAdministrative(adminAgentCtx, tx, adminAgentSession, now, auth.StepUp); err != nil {
			t.Fatalf("Admin agent administrative authority: %v", err)
		}
		if err := auth.RequireActorOwner(adminAgentCtx, tx, adminAgentSession, now, auth.StepUp); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("Admin agent RequireActorOwner = %v, want ErrSessionUnavailable", err)
		}
		if err := auth.RequireAgentOwnerGrant(adminAgentCtx, tx, adminAgentSession, authz.AccessMutate, true); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("Admin agent RequireAgentOwnerGrant = %v, want ErrSessionUnavailable", err)
		}
		ownerRouteCtx := auth.WithOperation(adminAgentCtx, auth.Operation{
			Key:   "POST /api/v1/mdm/profile-editors/filevault",
			AnyOf: []auth.Requirement{{All: []authz.Capability{authz.AccessMutate}, Presets: authz.StructuralOwnerPresets()}},
		})
		if err := auth.RequireAgentGrant(ownerRouteCtx, tx, adminAgentSession, authz.AccessMutate, true); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("Admin agent on structural Owner route = %v, want ErrSessionUnavailable", err)
		}
		personOnlyCtx := auth.WithOperation(adminAgentCtx, auth.Operation{
			Key:   "PUT /api/v1/oidc/admission",
			AnyOf: []auth.Requirement{{All: []authz.Capability{authz.AccessMutate}, PersonOnly: true}},
		})
		if err := auth.RequireAgentGrant(personOnlyCtx, tx, adminAgentSession, authz.AccessMutate, true); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("Admin agent on person-only route = %v, want ErrSessionUnavailable", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Structural routes (empty capability) follow the context Operation's
	// declared Presets: surviving Owner -> Admin credentials keep access to
	// Admin-compatible structural operations (e.g. device erasure) while
	// Owner-only, mixed-route and no-operation structural checks remain Owner-only.
	survivingStructCtx, _, _ := admitAgentSession(ctx, t, service, parent.Secret, "POST /api/v1/devices/{deviceId}/erase", "")
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		eraseOpCtx := auth.WithOperation(survivingStructCtx, auth.Operation{
			Key:   "POST /api/v1/devices/{deviceId}/erase",
			AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets()}},
		})
		if err := auth.RequireAgentOperation(eraseOpCtx, tx, issuer.user, "", false); err != nil {
			t.Fatalf("surviving Owner -> Admin agent on AdministrativePresets structural op = %v, want nil", err)
		}
		if err := auth.RequireAgentOwnerOperation(eraseOpCtx, tx, issuer.user, "", false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("surviving Owner -> Admin agent RequireAgentOwnerOperation = %v, want ErrSessionUnavailable", err)
		}
		revokeOpCtx := auth.WithOperation(survivingStructCtx, auth.Operation{
			Key:   "POST /api/v1/devices/{deviceId}/revoke",
			AnyOf: []auth.Requirement{{Presets: authz.StructuralOwnerPresets()}},
		})
		if err := auth.RequireAgentOperation(revokeOpCtx, tx, issuer.user, "", false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("surviving Owner -> Admin agent on StructuralOwnerPresets op = %v, want ErrSessionUnavailable", err)
		}
		mixedOpCtx := auth.WithOperation(survivingStructCtx, auth.OperationFor("POST /api/v1/mdm/enrolments/{enrolmentId}/settings-commands", authz.MDMRemoteOperations))
		if err := auth.RequireAgentOperation(mixedOpCtx, tx, issuer.user, "", false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("surviving Owner -> Admin agent on capability-only structural check = %v, want ErrSessionUnavailable", err)
		}
		if err := auth.RequireAgentOperation(survivingStructCtx, tx, issuer.user, "", false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("surviving Owner -> Admin agent without context Operation = %v, want ErrSessionUnavailable", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.assign(adminAgentCtx, adminAgentSession, targetOperator.user, access.RoleChoice{Role: authz.Owner}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Admin agent granting Owner = %v, want ErrForbidden", err)
	}
	if err := accessSvc.ChangeLifecycle(adminAgentCtx, adminAgentSession, actorOwner.user.String(), access.Disable); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Admin agent disabling Owner = %v, want ErrForbidden", err)
	}
	if err := c.assign(adminAgentCtx, adminAgentSession, targetOperator.user, access.RoleChoice{Role: authz.Auditor}); err != nil {
		t.Fatalf("Admin agent demoting Operator -> Auditor = %v, want nil", err)
	}

	// Bidirectional transition: promoting Admin back to Owner restores Owner
	// capabilities on the same surviving credential.
	if err := c.assign(ctx, actorOwner.session, issuer.user, access.RoleChoice{Role: authz.Owner}); err != nil {
		t.Fatalf("promote Admin -> Owner: %v", err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.RequireAgentUse(ctx, tx, policyUse.UseID, authz.PolicyActivate, true); err != nil {
			t.Fatalf("policy.activate after Admin -> Owner = %v, want nil", err)
		}
		if err := auth.RequireAgentUse(ctx, tx, structuralOwnerUse.UseID, "", true); err != nil {
			t.Fatalf("structural Owner after Admin -> Owner = %v, want nil", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Losing both Owner and Admin roles revokes parent, secrets agent and child
	// permanently; promoting back to Owner cannot revive them.
	if err := c.assign(ctx, actorOwner.session, issuer.user, access.RoleChoice{Role: authz.Operator}); err != nil {
		t.Fatalf("demote Owner -> Operator: %v", err)
	}
	if c.count(`SELECT count(*) FROM api_tokens WHERE id=ANY($1::uuid[]) AND revoked_at IS NOT NULL`, []uuid.UUID{uuid.MustParse(parent.Token.ID), uuid.MustParse(secretsAgent.Token.ID), uuid.MustParse(child.Token.ID), uuid.MustParse(enrolProfileAgent.Token.ID)}) != 4 {
		t.Fatal("losing both Owner and Admin did not revoke parent and child credentials")
	}
	for name, secret := range map[string]string{"parent": parent.Secret, "child": child.Secret} {
		if _, err := service.AdmitAgent(ctx, secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("%s after loss of both roles = %v, want ErrUnauthorized", name, err)
		}
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.RequireAgentUse(ctx, tx, adminCapableUse.UseID, authz.OperationsCreate, true); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("deferred work after loss of both roles = %v, want ErrSessionUnavailable", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.assign(ctx, actorOwner.session, issuer.user, access.RoleChoice{Role: authz.Owner}); err != nil {
		t.Fatalf("promote back to Owner: %v", err)
	}
	for name, secret := range map[string]string{"parent": parent.Secret, "child": child.Secret} {
		if _, err := service.AdmitAgent(ctx, secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("%s revived after promotion = %v, want ErrUnauthorized", name, err)
		}
	}

	// Disablement revokes parent and child permanently; reinstatement does not
	// revive either.
	disabledAdmin := c.minter(authz.Admin, 0)
	dParent, err := service.Mint(ctx, disabledAdmin.session, apitoken.MintInput{
		Name: "disabled-parent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	dpCtx, dpSession, _ := admitAgentSession(ctx, t, service, dParent.Secret, "POST /api/v1/access/api-tokens", authz.AccessMutate)
	dChild, err := service.Mint(dpCtx, dpSession, apitoken.MintInput{
		Name: "disabled-child", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := accessSvc.ChangeLifecycle(ctx, actorOwner.session, disabledAdmin.user.String(), access.Disable); err != nil {
		t.Fatalf("disable Admin: %v", err)
	}
	if err := accessSvc.ChangeLifecycle(ctx, actorOwner.session, disabledAdmin.user.String(), access.Reinstate); err != nil {
		t.Fatalf("reinstate Admin: %v", err)
	}
	for name, secret := range map[string]string{"disabled parent": dParent.Secret, "disabled child": dChild.Secret} {
		if _, err := service.AdmitAgent(ctx, secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("%s revived after reinstatement = %v, want ErrUnauthorized", name, err)
		}
	}
}

// AC1 + AC2: Active Owners and Admins may issue full agent credentials; other
// roles are denied management. An Admin cannot have a group limit.
func TestAdminAgentCredentialIssuanceLimitsAndOptIns(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	owner := c.minter(authz.Owner, 0)
	admin := c.minter(authz.Admin, 0)
	operator := c.minter(authz.Operator, 0)
	auditor := c.minter(authz.Auditor, 0)
	customUser := c.minter(authz.Auditor, 0)
	customRole := seedCustomRoleWithCapabilities(t, c, owner.user, "Custom Ops", authz.FleetRead, authz.OperationsRead, authz.OperationsCreate)
	c.exec(`UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, customUser.user, customRole)

	expiry := time.Now().UTC().Add(time.Hour)
	// Active Admin mints plain agent credential and agent:device-secrets opt-in.
	adminPlain, err := service.Mint(ctx, admin.session, apitoken.MintInput{Name: "admin-plain", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: expiry})
	if err != nil || adminPlain.Token.CreatedByUserID != admin.user.String() {
		t.Fatalf("Admin plain agent mint = %+v %v", adminPlain.Token, err)
	}
	adminSecrets, err := service.Mint(ctx, admin.session, apitoken.MintInput{Name: "admin-secrets", Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentDeviceSecrets}, ExpiresAt: expiry})
	if err != nil {
		t.Fatalf("Admin device-secrets agent mint: %v", err)
	}
	if _, err := service.AdmitGrantedAgent(ctx, adminSecrets.Secret, "POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal", apitoken.AgentDeviceSecrets); err != nil {
		t.Fatalf("Admin device-secrets AdmitGrantedAgent: %v", err)
	}

	// Admin-issued agent credential is admitted on Admin-compatible structural
	// operations (such as device erasure) and refused on Owner-only ones.
	adminStructCtx, _, _ := admitAgentSession(ctx, t, service, adminPlain.Secret, "POST /api/v1/devices/{deviceId}/erase", "")
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		eraseOpCtx := auth.WithOperation(adminStructCtx, auth.Operation{
			Key:   "POST /api/v1/devices/{deviceId}/erase",
			AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets()}},
		})
		if err := auth.RequireAgentOperation(eraseOpCtx, tx, admin.user, "", false); err != nil {
			t.Fatalf("Admin-issued agent on AdministrativePresets structural op = %v, want nil", err)
		}
		revokeOpCtx := auth.WithOperation(adminStructCtx, auth.Operation{
			Key:   "POST /api/v1/devices/{deviceId}/revoke",
			AnyOf: []auth.Requirement{{Presets: authz.StructuralOwnerPresets()}},
		})
		if err := auth.RequireAgentOperation(revokeOpCtx, tx, admin.user, "", false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("Admin-issued agent on StructuralOwnerPresets op = %v, want ErrSessionUnavailable", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// The confirmed Admin may grant either enrolment opt-in.
	if _, err := service.Mint(ctx, admin.session, apitoken.MintInput{Name: "admin-enrol", Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles}, ExpiresAt: expiry}); err != nil {
		t.Fatalf("Admin mint agent:enrolment-profiles: %v", err)
	}
	groupID, inScopeEndpoint := seedGroupWithEndpoint(t, c, owner.user, "Admin Scope Group")
	_, outOfScopeEndpoint := seedGroupWithEndpoint(t, c, owner.user, "Other Scope Group")
	if _, err := service.Mint(ctx, admin.session, apitoken.MintInput{
		Name:   "admin-preauth",
		Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentPreauthorizations},
		PreauthorizationGrant: &apitoken.PreauthorizationGrant{
			TargetGroupID:          groupID.String(),
			EndpointUpdateVariant:  "production",
			MaximumLifetimeSeconds: 3600,
		},
		ExpiresAt: expiry,
	}); err != nil {
		t.Fatalf("Admin mint agent:enrolment-preauthorizations: %v", err)
	}

	// Operator, Auditor and Custom roles cannot mint agent credentials.
	for name, caller := range map[string]auth.Session{"operator": operator.session, "auditor": auditor.session, "custom": customUser.session} {
		if _, err := service.Mint(ctx, caller, apitoken.MintInput{Name: name, Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: expiry}); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("%s mint agent:operations = %v, want ErrForbidden", name, err)
		}
	}

	// An invalid limit leaves the Admin and credential intact. Switching
	// to a limited Operator ends the credential, including admitted work.
	limitedAdmin := c.minter(authz.Admin, 0)
	limitedAgent, err := service.Mint(ctx, limitedAdmin.session, apitoken.MintInput{Name: "pre-limit-admin", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: expiry})
	if err != nil {
		t.Fatal(err)
	}
	limit := access.Scope{Kind: "groups", DeviceGroupIDs: []string{groupID.String()}}
	if err := c.assign(ctx, owner.session, limitedAdmin.user, access.RoleChoice{Role: authz.Admin, Scope: limit}); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("limited Admin: %v, want conflict", err)
	}
	limCtx, limSession, _ := admitAgentSession(ctx, t, service, limitedAgent.Secret, "GET /api/v1/devices/{deviceId}", authz.FleetRead)
	// Reports now support narrowed reads. Package detail still needs the
	// same fleet.read grant with fleet-wide coverage.
	const fleetRoute = "GET /api/v1/inventory/homebrew/package-rollups/detail"
	fleetCtx, fleetSession, _ := admitAgentSession(ctx, t, service, limitedAgent.Secret, fleetRoute, authz.FleetRead)
	if err := c.assign(ctx, owner.session, limitedAdmin.user, access.RoleChoice{Role: authz.Operator, Scope: limit}); err != nil {
		t.Fatal(err)
	}
	if c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NOT NULL`, limitedAgent.Token.ID) != 1 {
		t.Fatal("demotion left the agent token live")
	}
	if _, err := service.Mint(ctx, limitedAdmin.session, apitoken.MintInput{Name: "limited-mint", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: expiry}); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("limited Operator Mint = %v, want ErrForbidden", err)
	}
	if _, err := service.List(ctx, limitedAdmin.session); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("limited Operator List = %v, want ErrForbidden", err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		inScopeCtx := auth.WithOperation(limCtx, auth.OperationFor("GET /api/v1/devices/{deviceId}", authz.FleetRead), devicescope.Target{Kind: devicescope.TargetEndpoint, ID: inScopeEndpoint})
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, limitedAdmin.user, auth.LockNone)
		if err != nil {
			return err
		}
		for target, want := range map[uuid.UUID]bool{inScopeEndpoint: true, outOfScopeEndpoint: false} {
			d, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.OperationFor("devices.read", authz.FleetRead), devicescope.Target{Kind: devicescope.TargetEndpoint, ID: target})
			if err != nil || (d.Result == auth.Permit) != want {
				t.Fatalf("limited Operator read = %+v, %v; want permit=%t", d, err, want)
			}
		}
		if err := auth.RequireAgentGrant(inScopeCtx, tx, limSession, authz.FleetRead, false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("demoted agent in-scope endpoint = %v, want ErrSessionUnavailable", err)
		}
		outScopeCtx := auth.WithOperation(limCtx, auth.OperationFor("GET /api/v1/devices/{deviceId}", authz.FleetRead), devicescope.Target{Kind: devicescope.TargetEndpoint, ID: outOfScopeEndpoint})
		if err := auth.RequireAgentGrant(outScopeCtx, tx, limSession, authz.FleetRead, false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("demoted agent out-of-scope endpoint = %v, want ErrSessionUnavailable", err)
		}
		fleetRead := auth.WithOperation(fleetCtx, auth.OperationFor(fleetRoute, authz.FleetRead))
		if err := auth.RequireAgentGrant(fleetRead, tx, fleetSession, authz.FleetRead, false); !errors.Is(err, auth.ErrSessionUnavailable) {
			t.Fatalf("demoted agent fleet-wide route = %v, want ErrSessionUnavailable", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := c.assign(ctx, owner.session, limitedAdmin.user, access.RoleChoice{Role: authz.Admin}); err != nil {
		t.Fatal(err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		restored := auth.WithOperation(limCtx, auth.OperationFor("GET /api/v1/devices/{deviceId}", authz.FleetRead), devicescope.Target{Kind: devicescope.TargetEndpoint, ID: outOfScopeEndpoint})
		return auth.RequireAgentGrant(restored, tx, limSession, authz.FleetRead, false)
	}); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("demoted agent after restoring fleet-wide access: %v, want refusal", err)
	}
	if _, err := service.AdmitAgent(ctx, limitedAgent.Secret, "GET /api/v1/devices/{deviceId}"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("revoked credential revived: %v", err)
	}
	if err := service.Revoke(ctx, admin.session, adminPlain.Token.ID); err != nil {
		t.Fatalf("revoke Admin agent: %v", err)
	}
	if _, err := service.AdmitAgent(ctx, adminPlain.Secret, "GET /api/v1/devices/{deviceId}"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("revoked Admin agent = %v, want ErrUnauthorized", err)
	}
}

// AC4: Same-issuer rotation, parent expiry cap, independent children, opt-in
// non-delegation to children and self-rotation preserving own permissions while
// retiring the predecessor.
func TestAgentCredentialRotationExpiryIndependentChildrenAndOptIns(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	otherOwner := c.minter(authz.Owner, 0)

	for _, tc := range []struct {
		name  string
		role  authz.Role
		optIn apitoken.Scope
	}{
		{"Owner", authz.Owner, apitoken.AgentEnrolmentProfiles},
		{"Admin", authz.Admin, apitoken.AgentDeviceSecrets},
		{"Admin profiles", authz.Admin, apitoken.AgentEnrolmentProfiles},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := c.minter(tc.role, 0)
			parentExpiry := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
			parent, err := service.Mint(ctx, issuer.session, apitoken.MintInput{
				Name:      tc.name + "-parent",
				Scopes:    []apitoken.Scope{apitoken.AgentOperations, tc.optIn},
				ExpiresAt: parentExpiry,
			})
			if err != nil {
				t.Fatalf("mint parent: %v", err)
			}

			// Child never receives optional capabilities and cannot outlive its parent.
			pCtx, pSession, _ := admitAgentSession(ctx, t, service, parent.Secret, "POST /api/v1/access/api-tokens", authz.AccessMutate)
			if _, err := service.Mint(pCtx, pSession, apitoken.MintInput{
				Name:      "child-with-optin",
				Scopes:    []apitoken.Scope{apitoken.AgentOperations, tc.optIn},
				ExpiresAt: parentExpiry.Add(-time.Hour),
			}); !errors.Is(err, apitoken.ErrForbidden) {
				t.Fatalf("child with opt-in = %v, want ErrForbidden", err)
			}
			if _, err := service.Mint(pCtx, pSession, apitoken.MintInput{
				Name:      "child-outlives-parent",
				Scopes:    []apitoken.Scope{apitoken.AgentOperations},
				ExpiresAt: parentExpiry.Add(time.Hour),
			}); !errors.Is(err, apitoken.ErrLifetimeExceeded) {
				t.Fatalf("child outliving parent = %v, want ErrLifetimeExceeded", err)
			}
			child, err := service.Mint(pCtx, pSession, apitoken.MintInput{
				Name:      "plain-child",
				Scopes:    []apitoken.Scope{apitoken.AgentOperations},
				ExpiresAt: parentExpiry.Add(-time.Hour),
			})
			if err != nil {
				t.Fatalf("mint plain child: %v", err)
			}

			// Another issuer cannot rotate this credential.
			if _, err := service.Rotate(ctx, otherOwner.session, parent.Token.ID); !errors.Is(err, apitoken.ErrForbidden) {
				t.Fatalf("cross-issuer Rotate = %v, want ErrForbidden", err)
			}
			// Child cannot rotate an opt-in parent.
			cCtx, cSession, _ := admitAgentSession(ctx, t, service, child.Secret, "POST /api/v1/access/api-tokens/{tokenId}/rotate", authz.AccessMutate)
			if _, err := service.Rotate(cCtx, cSession, parent.Token.ID); !errors.Is(err, apitoken.ErrForbidden) {
				t.Fatalf("child rotating opt-in parent = %v, want ErrForbidden", err)
			}

			// Self-rotation preserves own optional permissions, caps expiry to
			// parent expiry, and ends the predecessor's eligibility for further rotation.
			rotCtx, rotSession, _ := admitAgentSession(ctx, t, service, parent.Secret, "POST /api/v1/access/api-tokens/{tokenId}/rotate", authz.AccessMutate)
			rotated, err := service.Rotate(rotCtx, rotSession, parent.Token.ID)
			if err != nil {
				t.Fatalf("self-rotation: %v", err)
			}
			if !slices.Contains(rotated.Token.Scopes, tc.optIn) || rotated.Token.ExpiresAt.After(parentExpiry) || !rotated.PreviousExpiresAt.Before(parentExpiry) {
				t.Fatalf("self-rotated token scopes=%v expires=%s prevExpires=%s, want opt-in %s, <= %s and shortened predecessor", rotated.Token.Scopes, rotated.Token.ExpiresAt, rotated.PreviousExpiresAt, tc.optIn, parentExpiry)
			}
			if _, err := service.Rotate(rotCtx, rotSession, parent.Token.ID); !errors.Is(err, apitoken.ErrNotRotatable) {
				t.Fatalf("second rotation of predecessor = %v, want ErrNotRotatable", err)
			}
			// Revoking the parent leaves independent child and rotated successor live.
			if err := service.Revoke(ctx, issuer.session, parent.Token.ID); err != nil {
				t.Fatalf("revoke parent: %v", err)
			}
			if _, err := service.AdmitAgent(ctx, parent.Secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
				t.Fatalf("revoked parent = %v, want ErrUnauthorized", err)
			}
			if _, err := service.AdmitAgent(ctx, child.Secret, "GET /api/v1/devices"); err != nil {
				t.Fatalf("independent child after parent revoke: %v", err)
			}
			if _, err := service.AdmitGrantedAgent(ctx, rotated.Secret, "POST /api/v1/test", tc.optIn); err != nil {
				t.Fatalf("self-rotated successor with %s: %v", tc.optIn, err)
			}
		})
	}
}

// AC3 (directory changes): SCIM group-role changes and deprovisioning revoke
// affected agent credentials and children under the issuer lock while keeping
// eligible read tokens; restoring directory membership cannot revive revoked
// credentials.
func TestSCIMDirectoryChangesRevokeAgentAndChildCredentials(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	owner := c.minter(authz.Owner, 0)
	scimSvc, err := scim.NewService(c.pool)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := scimSvc.RotateBearer(ctx, owner.session)
	if err != nil {
		t.Fatal(err)
	}
	scimActor, ok := scimSvc.VerifyBearer(ctx, bearer)
	if !ok {
		t.Fatal("VerifyBearer failed for freshly rotated SCIM bearer")
	}

	// Provision a directory Admin and mint parent agent, child agent and fleet:read.
	for group, role := range map[string]scim.ProvisionedRole{"dir-admins": scim.RoleAdmin, "dir-operators": scim.RoleOperator} {
		choice := scim.GroupMappingChoice{Role: role}
		preview, err := scimSvc.PreviewGroupMapping(ctx, group, choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := scimSvc.SetGroupMapping(ctx, owner.session, group, choice, preview.Version); err != nil {
			t.Fatal(err)
		}
	}
	dirUser, err := scimSvc.UpsertUser(ctx, scimActor, scim.User{
		ExternalID: "dir-admin-subject",
		UserName:   "dir-admin@example.test",
		Active:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scimSvc.ReplaceGroup(ctx, scimActor, scim.Group{
		ID:          "dir-admins",
		DisplayName: "Directory Admins",
		Members:     []string{dirUser.ID},
	}); err != nil {
		t.Fatal(err)
	}

	var dirUserID, dirIdentityID uuid.UUID
	if err := c.pool.QueryRow(ctx, `SELECT user_id, oidc_identity_id FROM scim_identities WHERE id=$1`, dirUser.ID).Scan(&dirUserID, &dirIdentityID); err != nil {
		t.Fatal(err)
	}
	var dirSession auth.Session
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, dirUserID, dirIdentityID, rand.Reader)
		if err != nil {
			return err
		}
		dirSession = minted.Session
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.exec(`UPDATE sessions SET fresh_at = clock_timestamp() WHERE id = $1`, dirSession.ID)

	parent, err := service.Mint(ctx, dirSession, apitoken.MintInput{
		Name: "dir-parent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("directory Admin mint agent: %v", err)
	}
	pCtx, pSession, _ := admitAgentSession(ctx, t, service, parent.Secret, "POST /api/v1/access/api-tokens", authz.AccessMutate)
	child, err := service.Mint(pCtx, pSession, apitoken.MintInput{
		Name: "dir-child", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("directory Admin mint child: %v", err)
	}
	fleetRead := mintAdmission(ctx, t, service, dirSession, apitoken.FleetRead)

	// Move directory user from Admin group to Operator group: agent parent &
	// child are revoked, while fleet:read stays usable (Operator holds fleet.read).
	if _, err := scimSvc.ReplaceGroup(ctx, scimActor, scim.Group{
		ID:          "dir-operators",
		DisplayName: "Directory Operators",
		Members:     []string{dirUser.ID},
	}); err != nil {
		t.Fatal(err)
	}
	if c.count(`SELECT count(DISTINCT role) FROM access_assignments WHERE user_id=$1 AND role_source='scim' AND role IN ('admin','operator')`, dirUserID) != 2 {
		t.Fatal("joining the second group did not retain both directory roles")
	}
	for name, secret := range map[string]string{"parent": parent.Secret, "child": child.Secret} {
		if _, err := service.AdmitAgent(ctx, secret, "GET /api/v1/devices"); err != nil {
			t.Fatalf("%s refused while directory Admin remains: %v", name, err)
		}
	}
	if _, err := scimSvc.ReplaceGroup(ctx, scimActor, scim.Group{
		ID:          "dir-admins",
		DisplayName: "Directory Admins",
		Members:     []string{},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdmitAgent(ctx, parent.Secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("directory-demoted parent = %v, want ErrUnauthorized", err)
	}
	if _, err := service.AdmitAgent(ctx, child.Secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("directory-demoted child = %v, want ErrUnauthorized", err)
	}
	if _, err := service.AdmitRead(ctx, fleetRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); err != nil {
		t.Fatalf("fleet:read after directory Admin -> Operator: %v", err)
	}

	// Re-adding to dir-admins does NOT revive revoked parent or child.
	if _, err := scimSvc.ReplaceGroup(ctx, scimActor, scim.Group{
		ID:          "dir-admins",
		DisplayName: "Directory Admins",
		Members:     []string{dirUser.ID},
	}); err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string]string{"parent": parent.Secret, "child": child.Secret} {
		if _, err := service.AdmitAgent(ctx, secret, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("%s revived after SCIM re-promotion = %v, want ErrUnauthorized", name, err)
		}
	}

	// SCIM deactivation revokes remaining read token permanently; reactivation
	// does not revive it.
	if err := scimSvc.DeactivateUser(ctx, scimActor, dirUser.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := scimSvc.UpsertUser(ctx, scimActor, scim.User{
		ExternalID: "dir-admin-subject",
		UserName:   "dir-admin@example.test",
		Active:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AdmitRead(ctx, fleetRead.Secret, apitoken.FleetRead, "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("fleet:read revived after SCIM reactivation = %v, want ErrUnauthorized", err)
	}
}
