package access

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Explicit assignment and the lifecycle's provenance and tombstone rules
// (#1667 AC1, AC3), on the complete schema.

type provisioningFixture struct {
	t       *testing.T
	ctx     context.Context
	h       *testdb.Harness
	owner   auth.Session
	service *Service
	conn    uuid.UUID
}

func newProvisioningFixture(t *testing.T) *provisioningFixture {
	t.Helper()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	f := &provisioningFixture{t: t, ctx: ctx, h: h, owner: owner, service: NewService(h.ApplicationPool(), audit.NewPostgresAppender())}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM oidc_connections WHERE state='active'`).Scan(&f.conn); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *provisioningFixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
		f.t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func (f *provisioningFixture) preassign(session auth.Session, subject string, role authz.Role, customRoleID string) (PreassignResult, error) {
	f.t.Helper()
	return f.service.Preassign(f.ctx, session, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: subject, Role: role, CustomRoleID: customRoleID})
}

func (f *provisioningFixture) customRole(name string, capabilities ...string) string {
	f.t.Helper()
	id := uuid.NewString()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, id, name, f.owner.UserID); err != nil {
		f.t.Fatal(err)
	}
	for _, capability := range capabilities {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1,$2)`, id, capability); err != nil {
			f.t.Fatal(err)
		}
	}
	return id
}

func TestPreassignBindsAnExactSubjectWithoutASessionOrSecret(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	got, err := f.preassign(f.owner, "assigned-subject", authz.Auditor, "")
	if err != nil || !got.Created {
		t.Fatalf("Preassign = %+v, %v", got, err)
	}
	var role, source string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT role, role_source FROM access_assignments WHERE user_id=$1`, got.UserID).Scan(&role, &source); err != nil || role != string(authz.Auditor) || source != "local" {
		t.Fatalf("user = %q %q err=%v", role, source, err)
	}
	if n := f.count(`SELECT count(*) FROM oidc_identities i JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer WHERE i.user_id=$1 AND i.subject='assigned-subject' AND i.state='active' AND c.state='active'`, got.UserID); n != 1 {
		t.Fatalf("active bound identities = %d", n)
	}
	for _, query := range []string{`SELECT count(*) FROM sessions WHERE user_id=$1`, `SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1`} {
		if n := f.count(query, got.UserID); n != 0 {
			t.Fatalf("%q = %d, want 0: assignment mints nothing", query, n)
		}
	}
	// The audit fact names actor, subject and role and never the provider subject.
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event_type='user.preassigned' AND actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object('role','auditor') AND data::text NOT LIKE '%assigned-subject%'`, f.owner.UserID, got.UserID); n != 1 {
		t.Fatalf("user.preassigned audit facts = %d", n)
	}

	// An identical live local assignment returns the existing user and audits nothing new.
	again, err := f.preassign(f.owner, "assigned-subject", authz.Auditor, "")
	if err != nil || again.Created || again.UserID != got.UserID {
		t.Fatalf("repeat = %+v, %v", again, err)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event_type='user.preassigned'`); n != 1 {
		t.Fatalf("repeat wrote audit facts: %d", n)
	}
	// A different role for the same subject is a conflict that changes nothing.
	if _, err := f.preassign(f.owner, "assigned-subject", authz.Operator, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting role = %v", err)
	}
	if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='auditor'`, got.UserID); n != 1 {
		t.Fatal("a conflicting assignment changed the user")
	}
}

func TestPreassignRefusesEveryConflictingOrUnauthorisedRequest(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	disabled, _ := f.preassign(f.owner, "disabled-subject", authz.Operator, "")
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, disabled.UserID, Disable); err != nil {
		t.Fatal(err)
	}
	removed, _ := f.preassign(f.owner, "removed-subject", authz.Operator, "")
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, removed.UserID, Remove); err != nil {
		t.Fatal(err)
	}
	managed, _ := f.preassign(f.owner, "managed-subject", authz.Operator, "")
	if _, err := f.h.AdminPool().Exec(f.ctx, `INSERT INTO scim_identities (id, connection_id, oidc_issuer, oidc_subject, external_id, user_name, user_id, oidc_identity_id, active, created_at, updated_at) SELECT gen_random_uuid(), connection_id, issuer, subject, 'managed-subject', 'managed', user_id, id, true, clock_timestamp(), clock_timestamp() FROM oidc_identities WHERE user_id=$1`, managed.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, `INSERT INTO oidc_emergency_selectors (connection_id, subject, claim_name, generation, updated_at) VALUES ($1,'reserved-subject','emergency',1,clock_timestamp())`, f.conn); err != nil {
		t.Fatal(err)
	}
	for name, subject := range map[string]string{"disabled": "disabled-subject", "removed": "removed-subject", "SCIM-managed": "managed-subject", "reserved": "reserved-subject"} {
		before := f.count(`SELECT count(*) FROM users`)
		if _, err := f.preassign(f.owner, subject, authz.Operator, ""); !errors.Is(err, ErrConflict) {
			t.Errorf("%s subject = %v, want a conflict", name, err)
		}
		if f.count(`SELECT count(*) FROM users`) != before {
			t.Errorf("%s subject created a user", name)
		}
	}
	// A disabled or removed subject is not reinstated by a repeat either.
	if n := f.count(`SELECT count(*) FROM users WHERE id IN ($1,$2) AND state='disabled'`, disabled.UserID, removed.UserID); n != 2 {
		t.Fatalf("disabled/removed users = %d", n)
	}

	operator := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	if _, err := f.preassign(operator, "by-operator", authz.Auditor, ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("operator preassign = %v, want forbidden", err)
	}
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	if _, err := f.preassign(admin, "by-admin-elevate", authz.Owner, ""); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("Admin preassigning Owner = %v, want invalid input", err)
	}
	// An aged proof is not elevated.
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 day' WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.preassign(f.owner, "unelevated", authz.Auditor, ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("aged proof preassign = %v, want forbidden", err)
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE sessions SET fresh_at = clock_timestamp() WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	// Owner is never assignable, and the request grammar is closed.
	for _, bad := range []PreassignRequest{
		{Subject: "x", Role: authz.Owner}, {Subject: "x"}, {Subject: "", Role: authz.Auditor}, {Subject: "x", Role: authz.Auditor, CustomRoleID: uuid.NewString()},
		{Subject: "x", Role: "custom"}, {Subject: "x", CustomRoleID: "not-a-uuid"},
	} {
		bad.Scope = Scope{Kind: "fleet"}
		if _, err := f.service.Preassign(f.ctx, f.owner, bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Preassign(%+v) = %v, want invalid input", bad, err)
		}
	}
	if _, err := f.preassign(f.owner, "no-such-role", "", uuid.NewString()); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("unknown custom role = %v, want invalid input", err)
	}
}

func TestPreassignCustomRoleObeysCeilingsAndAChangeToAPresetClearsIt(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	roleID := f.customRole("Fleet reader", string(authz.FleetRead), string(authz.ReportsRead))
	got, err := f.preassign(f.owner, "custom-subject", "", roleID)
	if err != nil || !got.Created || got.CustomRoleID != roleID {
		t.Fatalf("custom Preassign = %+v, %v", got, err)
	}
	if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='custom' AND custom_role_id=$2 AND role_source='local'`, got.UserID, roleID); n != 1 {
		t.Fatal("custom user is not stored as custom with local provenance")
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event_type='user.preassigned' AND subject_id=$1 AND data=jsonb_build_object('customRoleId',$2::text)`, got.UserID, roleID); n != 1 {
		t.Fatal("custom assignment audit fact missing")
	}
	if again, err := f.preassign(f.owner, "custom-subject", "", roleID); err != nil || again.Created {
		t.Fatalf("identical custom repeat = %+v, %v", again, err)
	}
	if _, err := f.preassign(f.owner, "custom-subject", authz.Auditor, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("preset over a custom assignment = %v, want conflict", err)
	}
	// A retired role is not assignable.
	retired := f.customRole("Retired reader", string(authz.FleetRead))
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE custom_roles SET revision=revision+1, retired_at=clock_timestamp(), retired_by_user_id=$2 WHERE id=$1`, retired, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.preassign(f.owner, "retired-subject", "", retired); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("retired role = %v, want invalid input", err)
	}

	// Access can change a custom-role user to a preset: the custom role is cleared.
	if err := assignChoice(f.ctx, t, f.service, f.owner, got.UserID, RoleChoice{Role: authz.Operator, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("replacement of a custom-role user = %v", err)
	}
	if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='operator' AND custom_role_id IS NULL AND role_source='local'`, got.UserID); n != 1 {
		t.Fatal("a role change left the custom role or provenance behind")
	}
	// An Admin can promote a custom-role user to Admin and demote them again.
	again, err := f.preassign(f.owner, "custom-two", "", roleID)
	if err != nil {
		t.Fatal(err)
	}
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	if err := assignChoice(f.ctx, t, f.service, admin, again.UserID, RoleChoice{Role: authz.Admin, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("Admin granting Admin = %v", err)
	}
	if err := assignChoice(f.ctx, t, f.service, admin, again.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("Admin moving another Admin to Auditor = %v", err)
	}
}

func TestPreassignByAdminAllowsCustomAndNonOwnerPresets(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	roleID := f.customRole("Fleet reader", string(authz.FleetRead), string(authz.ReportsRead))
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	got, err := f.preassign(admin, "admin-custom", "", roleID)
	if err != nil || !got.Created || got.CustomRoleID != roleID {
		t.Fatalf("Admin custom Preassign = %+v, %v", got, err)
	}
	if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='custom' AND custom_role_id=$2 AND role_source='local'`, got.UserID, roleID); n != 1 {
		t.Fatal("Admin-assigned user is not stored as custom with local provenance")
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event_type='user.preassigned' AND subject_id=$1 AND actor_user_id=$2`, got.UserID, admin.UserID); n != 1 {
		t.Fatal("Admin custom assignment audit fact missing or not attributed to the Admin")
	}
	for _, role := range []authz.Role{authz.Admin, authz.Operator, authz.Auditor} {
		preset, err := f.preassign(admin, "admin-"+string(role), role, "")
		if err != nil || !preset.Created || preset.Role != role {
			t.Fatalf("Admin %s Preassign = %+v, %v", role, preset, err)
		}
		if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role=$2 AND custom_role_id IS NULL AND role_source='local'`, preset.UserID, string(role)); n != 1 {
			t.Fatalf("Admin-assigned %s user missing local provenance", role)
		}
	}
	if _, err := f.service.Preassign(f.ctx, admin, PreassignRequest{Subject: "limited-admin", Role: authz.Admin, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{uuid.NewString()}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("limited Admin preassignment = %v, want conflict", err)
	}
	operator := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	if _, err := f.preassign(operator, "operator-custom", "", roleID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator custom Preassign = %v, want forbidden", err)
	}
}

// agentUse stores one admitted use of an agent credential the issuer holds,
// as the API router records it before the handler runs, and returns the
// request context and session the router hands the handler.
func (f *provisioningFixture) agentUse(issuer string) (context.Context, auth.Session) {
	f.t.Helper()
	token, use := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(token.String()))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'preassign agent',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{token, digest[:], issuer}},
		{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, []any{token}},
		{`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/access/users',clock_timestamp())`, []any{use, issuer, token}},
	} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			f.t.Fatal(err)
		}
	}
	session := auth.Session{UserID: issuer, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.AccessMutate}}
	return audit.WithAgentUse(auth.WithAdmittedAgent(f.ctx, session), use), session
}

// An agent credential carries its issuing Owner's authority on preassignment
// (owner ruling 2026-12-10, #3336): a preset or a custom role, no browser
// step-up, the issuer and credential rechecked live, and the new user and its
// audit fact linked to the credential use.
func TestPreassignByAnOwnersAgentCredentialIsLinkedToTheUse(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	roleID := f.customRole("Help desk", string(authz.FleetRead))
	for _, test := range []struct {
		subject string
		role    authz.Role
		custom  string
		stored  string
	}{
		{"agent-preset", authz.Operator, "", "operator"},
		{"agent-custom", "", roleID, "custom"},
	} {
		ctx, grant := f.agentUse(f.owner.UserID)
		got, err := f.service.Preassign(ctx, grant, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: test.subject, Role: test.role, CustomRoleID: test.custom})
		if err != nil || !got.Created {
			t.Fatalf("%s: agent Preassign = %+v, %v", test.subject, got, err)
		}
		if n := f.count(`SELECT count(*) FROM access_assignments u JOIN oidc_identities i ON i.user_id=u.user_id WHERE u.user_id=$1 AND u.role=$2 AND u.role_source='local' AND i.subject=$3 AND i.state='active'`, got.UserID, test.stored, test.subject); n != 1 {
			t.Fatalf("%s: the agent-assigned user is not bound with local provenance", test.subject)
		}
		if f.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id JOIN access_assignments u ON u.current_role_event_id=e.id WHERE e.event_type='user.role-assigned' AND e.actor_user_id=$1 AND e.subject_id=$2 AND d.use_event_id=$3 AND e.data->>'agentUseId'=d.use_event_id::text`, f.owner.UserID, got.UserID, grant.AgentGrant.UseID) != 1 {
			t.Fatal("assignment did not preserve the issuing Owner's agent use")
		}
		if n := f.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id WHERE e.event_type='user.preassigned' AND e.actor_user_id=$1 AND e.subject_id=$2 AND d.use_event_id=$3`, f.owner.UserID, got.UserID, grant.AgentGrant.UseID); n != 1 {
			t.Fatalf("%s: the audit fact does not name the issuing Owner or is not linked to the use", test.subject)
		}
		if n := f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, grant.AgentGrant.UseID, got.UserID); n != 1 {
			t.Fatalf("%s: the new user is not linked to the credential use", test.subject)
		}
	}

	// An Admin's agent may grant Admin but not Owner.
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	adminAllowedCtx, adminAllowedGrant := f.agentUse(admin.UserID)
	if got, err := f.service.Preassign(adminAllowedCtx, adminAllowedGrant, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "admin-agent-custom", CustomRoleID: roleID}); err != nil || !got.Created {
		t.Fatalf("Admin agent Preassign custom role = %+v, %v; want created", got, err)
	}
	adminCtx, adminGrant := f.agentUse(admin.UserID)
	if _, err := f.service.Preassign(adminCtx, adminGrant, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "admin-agent-owner", Role: authz.Owner}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Admin agent granting Owner = %v, want invalid input", err)
	}
	if got, err := f.service.Preassign(adminCtx, adminGrant, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "admin-agent-admin", Role: authz.Admin}); err != nil || !got.Created || got.Role != authz.Admin {
		t.Fatalf("Admin agent granting Admin = %+v, %v", got, err)
	}
	users := f.count(`SELECT count(*) FROM users`)
	operator := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	operatorCtx, operatorGrant := f.agentUse(operator.UserID)
	if _, err := f.service.Preassign(operatorCtx, operatorGrant, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "operator-agent", CustomRoleID: roleID}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("credential issued by an Operator = %v, want forbidden", err)
	}
	revokedCtx, revoked := f.agentUse(f.owner.UserID)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, revoked.AgentGrant.TokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Preassign(revokedCtx, revoked, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "revoked-agent", Role: authz.Auditor}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked credential = %v, want forbidden", err)
	}
	expiredCtx, expired := f.agentUse(f.owner.UserID)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '1 hour', expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expired.AgentGrant.TokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Preassign(expiredCtx, expired, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "expired-agent", Role: authz.Auditor}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expired credential = %v, want forbidden", err)
	}
	// mutation=true locks the credential row through commit: an in-flight revoke
	// blocks the preassignment and forces it to fail once committed.
	lockCtx, lockGrant := f.agentUse(f.owner.UserID)
	holder, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(f.ctx, `SELECT id FROM api_tokens WHERE id=$1 FOR UPDATE`, lockGrant.AgentGrant.TokenID); err != nil {
		t.Fatal(err)
	}
	lockResult := make(chan error, 1)
	go func() {
		_, err := f.service.Preassign(lockCtx, lockGrant, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "locked-agent", Role: authz.Auditor})
		lockResult <- err
	}()
	select {
	case err := <-lockResult:
		t.Fatalf("Preassign returned %v while token lock was held", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := holder.Exec(f.ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, lockGrant.AgentGrant.TokenID); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-lockResult; !errors.Is(err, ErrForbidden) {
		t.Fatalf("Preassign after committed token revocation = %v, want forbidden", err)
	}

	narrowCtx, narrow := f.agentUse(f.owner.UserID)
	narrow.AgentGrant.Capability = authz.AccessRead
	if _, err := f.service.Preassign(narrowCtx, narrow, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "read-agent", Role: authz.Auditor}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("use admitted for access.read = %v, want forbidden", err)
	}
	read := auth.Session{UserID: f.owner.UserID, ReadGrant: &auth.ReadGrant{TokenID: uuid.New(), UseID: uuid.New(), Scope: "fleet:read", Capability: authz.FleetRead}}
	if _, err := f.service.Preassign(f.ctx, read, PreassignRequest{Scope: Scope{Kind: "fleet"}, Subject: "read-grant", Role: authz.Auditor}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("read-scoped token = %v, want invalid input", err)
	}
	if n := f.count(`SELECT count(*) FROM users`); n != users+1 {
		t.Fatalf("refused agent assignments wrote users: %d, want %d (only the seeded Operator)", n, users+1)
	}
}

// An Owner's agent credential carries the issuing Owner's authority across user
// lifecycle mutations, custom-role assignment and device-group scoping (#3336),
// skipping browser step-up while attributing audit and resource effects.
func TestAccessLifecycleAndScopeByOwnersAgentCredential(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	roleID := f.customRole("Help desk", string(authz.FleetRead))
	subject, err := f.preassign(f.owner, "agent-target", authz.Operator, "")
	if err != nil {
		t.Fatal(err)
	}
	groupID := seedScopeGroup(f.ctx, t, f.h, f.owner.UserID)

	// One mutation has two distinct facts: the original lifecycle event and
	// the prospective assignment now bound to this user. Count every link
	// for the use so an unrelated actor, subject or event cannot hide here.
	requireRoleEdit := func(use uuid.UUID, role authz.Role, custom string) {
		t.Helper()
		if n := f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1`, use); n != 1 {
			t.Fatalf("role edit resource effects = %d, want exactly one", n)
		}
		if n := f.count(`SELECT count(*) FROM api_agent_domain_events WHERE use_event_id=$1`, use); n != 2 {
			t.Fatalf("role edit domain links = %d, want only change and assignment", n)
		}
		if n := f.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id
WHERE d.use_event_id=$1 AND e.actor_user_id=$2 AND e.subject_id=$3 AND e.actor_device_id IS NULL
  AND e.event_type='user.role.changed' AND e.data='{}'::jsonb`, use, f.owner.UserID, subject.UserID); n != 1 {
			t.Fatalf("linked original role changes = %d, want one", n)
		}
		if n := f.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id
JOIN access_assignments u ON u.user_id=e.subject_id AND u.current_role_event_id=e.id
JOIN oidc_identities i ON i.user_id=u.user_id AND i.connection_id=$4
WHERE d.use_event_id=$1 AND e.actor_user_id=$2 AND e.subject_id=$3 AND e.actor_device_id IS NULL
  AND e.event_type='user.role-assigned' AND u.role_source='local' AND u.role=$5
  AND u.custom_role_id IS NOT DISTINCT FROM NULLIF($6::text,'')::uuid
  AND e.data=(jsonb_build_object('source','edit','connectionId',i.connection_id,'identityId',i.id,'agentUseId',d.use_event_id)
    || CASE WHEN $6='' THEN jsonb_build_object('preset',u.role) ELSE jsonb_build_object('customRoleId',u.custom_role_id) END)`,
			use, f.owner.UserID, subject.UserID, f.conn, role, custom); n != 1 {
			t.Fatalf("linked current role assignments = %d, want one", n)
		}
	}

	ctx, grant := f.agentUse(f.owner.UserID)
	if err := assignChoice(ctx, t, f.service, grant, subject.UserID, RoleChoice{Role: authz.Admin, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("agent assignment = %v", err)
	}
	if n := f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, grant.AgentGrant.UseID, subject.UserID); n != 1 {
		t.Fatalf("assignment resource effects = %d, want 1", n)
	}
	requireRoleEdit(grant.AgentGrant.UseID, authz.Admin, "")

	ctx, grant = f.agentUse(f.owner.UserID)
	if err := assignChoice(ctx, t, f.service, grant, subject.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("agent custom assignment = %v", err)
	}
	if n := f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='custom' AND custom_role_id=$2`, subject.UserID, roleID); n != 1 {
		t.Fatal("agent custom assignment did not store custom role")
	}
	if n := f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, grant.AgentGrant.UseID, subject.UserID); n != 1 {
		t.Fatalf("custom assignment resource effects = %d, want 1", n)
	}
	requireRoleEdit(grant.AgentGrant.UseID, authz.Custom, roleID)

	ctx, grant = f.agentUse(f.owner.UserID)
	if err := assignScope(ctx, t, f.service, grant, subject.UserID, []string{groupID}); err != nil {
		t.Fatalf("agent scope replacement = %v", err)
	}
	if n := f.count(`SELECT count(*) FROM access_assignment_groups g JOIN access_assignments a ON a.id=g.assignment_id WHERE a.user_id=$1 AND g.group_id=$2`, subject.UserID, groupID); n != 1 {
		t.Fatal("agent scope replacement did not store scope")
	}
	if n := f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, grant.AgentGrant.UseID, subject.UserID); n != 1 {
		t.Fatalf("scope replacement resource effects = %d, want 1", n)
	}

	ctx, grant = f.agentUse(f.owner.UserID)
	if err := f.service.ChangeLifecycle(ctx, grant, subject.UserID, Disable); err != nil {
		t.Fatalf("agent ChangeLifecycle(Disable) = %v", err)
	}
	ctx, grant = f.agentUse(f.owner.UserID)
	if err := f.service.ChangeLifecycle(ctx, grant, subject.UserID, Reinstate); err != nil {
		t.Fatalf("agent ChangeLifecycle(Reinstate) = %v", err)
	}
	ctx, grant = f.agentUse(f.owner.UserID)
	if err := f.service.ChangeLifecycle(ctx, grant, subject.UserID, Remove); err != nil {
		t.Fatalf("agent ChangeLifecycle(Remove) = %v", err)
	}

	// An Admin's agent credential follows the issuer's own ceiling.
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	adminCtx, adminGrant := f.agentUse(admin.UserID)
	otherAdmin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	other, err := f.preassign(f.owner, "agent-other", authz.Operator, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := assignChoice(adminCtx, t, f.service, adminGrant, other.UserID, RoleChoice{Role: authz.Owner, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Admin agent granting Owner = %v, want forbidden", err)
	}
	if err := assignChoice(adminCtx, t, f.service, adminGrant, f.owner.UserID, RoleChoice{Role: authz.Admin, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Admin agent demoting Owner = %v, want forbidden", err)
	}
	if err := f.service.ChangeLifecycle(adminCtx, adminGrant, otherAdmin.UserID, Disable); err != nil {
		t.Fatalf("Admin agent disabling Admin = %v", err)
	}
	if f.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id WHERE e.subject_id=$1 AND e.actor_user_id=$2 AND d.use_event_id=$3 AND e.event_type='user.disabled'`, otherAdmin.UserID, admin.UserID, adminGrant.AgentGrant.UseID) != 1 {
		t.Fatal("disabling another Admin did not preserve the issuer and use")
	}
	adminCtx, adminGrant = f.agentUse(admin.UserID)
	if err := assignChoice(adminCtx, t, f.service, adminGrant, other.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("Admin agent assignment (Operator to Auditor) = %v, want nil", err)
	}
	adminCtx, adminGrant = f.agentUse(admin.UserID)
	if err := assignChoice(adminCtx, t, f.service, adminGrant, other.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("Admin agent custom assignment = %v, want nil", err)
	}
	adminCtx, adminGrant = f.agentUse(admin.UserID)
	if err := assignScope(adminCtx, t, f.service, adminGrant, other.UserID, []string{groupID}); err != nil {
		t.Fatalf("Admin agent scope replacement = %v, want nil", err)
	}
	operator := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	opCtx, opGrant := f.agentUse(operator.UserID)
	if err := assignChoice(opCtx, t, f.service, opGrant, other.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator agent assignment = %v, want forbidden", err)
	}
	if err := assignChoice(opCtx, t, f.service, opGrant, other.UserID, RoleChoice{CustomRoleID: roleID, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator agent custom assignment = %v, want forbidden", err)
	}
	if err := assignScope(opCtx, t, f.service, opGrant, other.UserID, []string{groupID}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator agent scope replacement = %v, want forbidden", err)
	}
}

func TestRemoveLeavesATerminalTombstone(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	got, err := f.preassign(f.owner, "tombstone-subject", authz.Operator, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, got.UserID, Remove); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE id=$1 AND state='disabled' AND removed_at IS NOT NULL`, got.UserID); n != 1 {
		t.Fatal("Remove left no tombstone")
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, got.UserID, Reinstate); !errors.Is(err, ErrConflict) {
		t.Fatalf("Reinstate of a removed user = %v, want conflict", err)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE id=$1 AND state='disabled' AND removed_at IS NOT NULL`, got.UserID); n != 1 {
		t.Fatal("a refused Reinstate changed the tombstone")
	}
	// A merely disabled user is reinstated by its identity binding, and a Disable leaves no tombstone.
	other, err := f.preassign(f.owner, "disabled-only", authz.Operator, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, other.UserID, Disable); err != nil {
		t.Fatal(err)
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, other.UserID, Reinstate); err != nil {
		t.Fatalf("Reinstate of a disabled OIDC user = %v", err)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE id=$1 AND state='active' AND removed_at IS NULL`, other.UserID); n != 1 {
		t.Fatal("a disabled user was not reinstated")
	}
}

func TestAccessCannotEditTheProtectedEmergencyOwner(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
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
	if err := f.service.SetNativeDisplayName(f.ctx, f.owner, protectedID.String(), nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("emergency Owner name edit = %v, want conflict", err)
	}
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	for _, action := range []struct {
		action string
		role   authz.Role
	}{{replaceAssignments, authz.Auditor}, {Disable, ""}, {Remove, ""}} {
		if err := applyTestAction(f.ctx, t, f.service, admin, protectedID.String(), action.action, action.role); !errors.Is(err, ErrForbidden) {
			t.Errorf("Admin %s of the emergency Owner = %v, want forbidden", action.action, err)
		}
		if err := applyTestAction(f.ctx, t, f.service, f.owner, protectedID.String(), action.action, action.role); !errors.Is(err, ErrConflict) {
			t.Errorf("%s of the protected emergency Owner = %v, want a conflict", action.action, err)
		}
	}
	if n := f.count(`SELECT count(*) FROM access_assignments a JOIN users u ON u.id=a.user_id WHERE a.user_id=$1 AND a.role='owner' AND u.state='active' AND removed_at IS NULL AND role_source='emergency'`, protectedID); n != 1 {
		t.Fatal("the protected Owner changed")
	}
	// A refused edit leaves no audit fact behind.
	if n := f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, protectedID); n != 0 {
		t.Fatalf("a refused edit audited %d facts", n)
	}
}

// A local write must not override directory control. A retired namespace
// no longer controls the person.
func TestChangeRoleOnADirectoryManagedUserKeepsTheDirectoryAsItsSource(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	managed := func(subject string) string {
		t.Helper()
		result, err := f.preassign(f.owner, subject, authz.Auditor, "")
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO scim_identities (id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) SELECT gen_random_uuid(),connection_id,subject,subject,user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE user_id=$1`, result.UserID)
		exec(`UPDATE access_assignments SET role_source='scim',current_role_event_id=NULL WHERE user_id=$1`, result.UserID)
		return result.UserID
	}
	change := func(user string, role authz.Role, want string) {
		t.Helper()
		if err := assignChoice(f.ctx, t, f.service, f.owner, user, RoleChoice{Role: role, Scope: Scope{Kind: "fleet"}}); err != nil {
			t.Fatalf("change role: %v", err)
		}
		if f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role=$2 AND role_source=$3`, user, string(role), want) != 1 {
			t.Fatalf("after a change to %s the source is not %s", role, want)
		}
	}
	directory := managed("directory-subject")
	for _, role := range []authz.Role{authz.Operator, authz.Owner} {
		if err := assignChoice(f.ctx, t, f.service, f.owner, directory, RoleChoice{Role: role, Scope: Scope{Kind: "fleet"}}); !errors.Is(err, ErrConflict) {
			t.Fatalf("directory override to %s: %v", role, err)
		}
	}
	for _, action := range []string{Disable, Remove, Reinstate} {
		if err := f.service.ChangeLifecycle(f.ctx, f.owner, directory, action); !errors.Is(err, ErrConflict) {
			t.Fatalf("directory lifecycle %s: %v", action, err)
		}
	}
	if f.count(`SELECT count(*) FROM access_assignments a JOIN users u ON u.id=a.user_id WHERE u.id=$1 AND a.role='auditor' AND a.role_source='scim' AND u.state='active'`, directory) != 1 {
		t.Fatal("directory authority changed")
	}
	historic := managed("historic-subject")
	retained := managed("retained-subject")
	local, err := f.preassign(f.owner, "local-subject", authz.Auditor, "")
	if err != nil {
		t.Fatal(err)
	}
	change(local.UserID, authz.Operator, RoleSourceLocal)
	exec(`UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`)
	// The Owner signs in again through the namespace that replaces it.
	bindIdentity(f.ctx, t, f.h, f.owner)
	change(historic, authz.Operator, RoleSourceLocal)
	before := displayed(f.ctx, t, f.service, retained)
	set := AssignmentSet{ExpectedVersion: before.Version, Assignments: []RoleChoice{
		before.Assignments[0].RoleChoice, {Role: authz.Operator, Scope: Scope{Kind: "fleet"}},
	}}
	if _, err := f.service.SetAssignments(f.ctx, f.owner, retained, set); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role_source='local'
 AND ((id=$2 AND role='auditor') OR role='operator')`, retained, before.Assignments[0].ID) != 2 {
		t.Fatal("retired namespace left mixed local and directory grants")
	}
}
