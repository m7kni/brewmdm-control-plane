package customrole_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

type fixture struct {
	t          *testing.T
	ctx        context.Context
	h          *testdb.Harness
	svc        *customrole.Service
	owner      uuid.UUID
	identity   uuid.UUID
	ownerLogin auth.Session
}

func start(t *testing.T) *fixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	base, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	f := &fixture{t: t, h: h, ctx: base, svc: customrole.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), owner: uuid.New()}
	f.seedUser(f.owner, authz.Owner, nil)
	f.identity = testdb.EnsureIdentity(f.ctx, t, h.ApplicationPool(), f.owner)
	f.ownerLogin = f.login(f.owner, f.identity)
	return f
}

func (f *fixture) seedUser(user uuid.UUID, role authz.Role, customID any) {
	f.t.Helper()
	f.exec(`INSERT INTO users(id) VALUES($1)`, user)
	f.exec(`INSERT INTO access_assignments(user_id,role,custom_role_id,limited) VALUES($1,$2,$3,false)`, user, role, customID)
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.h.AdminPool().Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("seed synthetic state: %v", err)
	}
}

func (f *fixture) login(user, identity uuid.UUID) auth.Session {
	f.t.Helper()
	var session auth.Session
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		minted, err := auth.MintOIDCGeneralSessionV1(f.ctx, tx, user, identity, rand.Reader)
		session = minted.Session
		clear(minted.Credentials.SessionToken)
		clear(minted.Credentials.CSRFToken)
		if err != nil {
			return err
		}
		// Ordinary startup-bound sign-in starts without elevation.
		_, err = tx.Exec(f.ctx, `UPDATE sessions SET fresh_at=created_at-make_interval(secs => $2) WHERE id=$1`, session.ID, authz.FreshnessWindow.Seconds())
		return err
	}); err != nil {
		f.t.Fatalf("mint synthetic OIDC session: %v", err)
	}
	return session
}

func (f *fixture) confirm(session auth.Session, identity uuid.UUID) {
	f.t.Helper()
	user, id := uuid.MustParse(session.UserID), uuid.MustParse(session.ID)
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		for _, sql := range []string{
			`SELECT connection.id FROM oidc_connections AS connection JOIN oidc_identities AS identity ON identity.connection_id=connection.id WHERE identity.id=$1 FOR UPDATE OF connection`,
			`SELECT id FROM oidc_identities WHERE id=$1 FOR UPDATE`,
		} {
			if _, err := tx.Exec(f.ctx, sql, identity); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(f.ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, user); err != nil {
			return err
		}
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(f.ctx, tx, user, id, identity)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(f.ctx, tx, user, id, identity, generation, now)
	}); err != nil {
		f.t.Fatalf("confirm synthetic session: %v", err)
	}
}

func (f *fixture) count(sql string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, sql, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fixture) events(id uuid.UUID) int {
	f.t.Helper()
	return f.count(`SELECT count(*) FROM audit_events WHERE event_type LIKE 'access.role.%' AND subject_id=$1`, id)
}

func (f *fixture) create(name string, set ...string) customrole.Version {
	f.t.Helper()
	v, err := f.svc.Create(f.ctx, f.ownerLogin, customrole.Definition{Name: name, Capabilities: set})
	if err != nil || v.ID == uuid.Nil || v.Revision != 1 {
		f.t.Fatalf("create = %v, %v; want new revision one", v, err)
	}
	return v
}

func (f *fixture) audit(event audit.FoundationEventName, version customrole.Version, delta string) {
	f.t.Helper()
	if got := f.count(`SELECT count(*) FROM audit_events WHERE event_type=$1 AND actor_user_id=$2 AND subject_id=$3 AND data=$4::jsonb`, event, f.owner, version.ID, delta); got != 1 {
		f.t.Fatalf("matching %s facts = %d, want one", event, got)
	}
}

// The catalogue read takes no row locks: a transaction holding the Owner's user
// and session rows does not stall it.
func TestCatalogueReadDoesNotLockTheOwnerRows(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	f.create("Synthetic reader", "fleet.read")
	holder, err := f.h.AdminPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Rollback(context.Background()) })
	if _, err := holder.Exec(f.ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, f.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(f.ctx, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE`, f.ownerLogin.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	catalogue, err := f.svc.List(ctx, f.ownerLogin)
	if err != nil || len(catalogue.Items) != 1 {
		t.Fatalf("List while the Owner rows are locked = %v, %v; want one item without waiting", catalogue.Items, err)
	}
}

func TestCatalogueReadRequiresLiveAdministrativeSession(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	f.create("Synthetic reader", "fleet.read")
	if c, err := f.svc.List(f.ctx, f.ownerLogin); err != nil || len(c.Items) != 1 {
		t.Fatalf("Owner List = %v, %v; want one item", c.Items, err)
	}
	for _, role := range []authz.Role{authz.Admin, authz.Custom} {
		user := uuid.New()
		var roleID any
		if role == authz.Custom {
			roleID = f.create("Other reader", "access.read").ID
		}
		f.seedUser(user, role, roleID)
		var other uuid.UUID
		if err := f.h.AdminPool().QueryRow(f.ctx, `INSERT INTO oidc_identities (connection_id,issuer,subject,user_id)
SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active' RETURNING id`, "synthetic-"+user.String(), user).Scan(&other); err != nil {
			t.Fatal(err)
		}
		catalogue, err := f.svc.List(f.ctx, f.login(user, other))
		if role == authz.Admin {
			if err != nil || len(catalogue.Items) != 1 || catalogue.Items[0].Name != "Synthetic reader" {
				t.Fatalf("Admin catalogue = %+v, %v", catalogue, err)
			}
		} else if !errors.Is(err, customrole.ErrForbidden) {
			t.Fatalf("%s List = %v; want forbidden", role, err)
		}
	}
	f.exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.ownerLogin.ID)
	if _, err := f.svc.List(f.ctx, f.ownerLogin); !errors.Is(err, customrole.ErrForbidden) {
		t.Fatalf("revoked Owner List = %v; want forbidden", err)
	}
}

func TestRoleDefinitionsRequireTheExactFreshOIDCOwnerSession(t *testing.T) {
	f := start(t)
	routine := f.login(f.owner, f.identity)
	def := customrole.Definition{Name: "Synthetic reader", Capabilities: []string{"fleet.read"}}
	refuse := func(ctx context.Context, login auth.Session, prompt bool) {
		t.Helper()
		ctx = auth.WithStepUpSignal(ctx)
		if _, err := f.svc.Create(ctx, login, def); !errors.Is(err, customrole.ErrForbidden) || auth.StepUpRequired(ctx) != prompt {
			t.Fatalf("create refusal = %v, prompt=%t; want forbidden, prompt=%t", err, auth.StepUpRequired(ctx), prompt)
		}
	}
	refuse(f.ctx, f.ownerLogin, true)
	f.confirm(f.ownerLogin, f.identity)
	refuse(f.ctx, routine, true)

	localID := uuid.New()
	tokenDigest := sha256.Sum256([]byte("synthetic token:" + localID.String()))
	csrfDigest := sha256.Sum256([]byte("synthetic csrf:" + localID.String()))
	f.exec(`INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '20 minutes',clock_timestamp()+interval '1 hour')`, localID, f.owner, tokenDigest[:], csrfDigest[:])
	refuse(f.ctx, auth.Session{ID: localID.String(), UserID: f.owner.String(), Scope: authz.GeneralSession}, false)

	for _, role := range []authz.Role{authz.Admin, authz.Custom} {
		user := uuid.New()
		var roleID any
		if role == authz.Custom {
			roleID = f.create("Other reader", "access.read").ID
		}
		f.seedUser(user, role, roleID)
		var other uuid.UUID
		if err := f.h.AdminPool().QueryRow(f.ctx, `INSERT INTO oidc_identities (connection_id,issuer,subject,user_id)
SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active' RETURNING id`, "synthetic-"+user.String(), user).Scan(&other); err != nil {
			t.Fatal(err)
		}
		login := f.login(user, other)
		refuse(f.ctx, login, role == authz.Admin)
		f.confirm(login, other)
		if role == authz.Admin {
			created, err := f.svc.Create(f.ctx, login, customrole.Definition{Name: "Admin reader", Capabilities: def.Capabilities})
			if err != nil || f.events(created.ID) != 1 {
				t.Fatalf("confirmed Admin create = %+v, %v", created, err)
			}
		} else {
			refuse(f.ctx, login, false)
		}
	}
	if f.count(`SELECT count(*) FROM custom_roles WHERE name=$1`, def.Name) != 0 {
		t.Fatal("a refusal created a definition")
	}
	created := f.create(def.Name, "fleet.read")
	f.audit(audit.CustomRoleCreated, created, `{"schemaVersion":1,"revision":1,"added":["fleet.read"],"removed":[]}`)
	if f.events(created.ID) != 1 {
		t.Fatal("create did not record exactly one role fact")
	}
}

func TestReferencedRoleCanOnlyBeRenamed(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	accessService := access.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender())
	v := f.create("Referenced reader", "fleet.read", "audit.read")
	assigned, err := accessService.Preassign(f.ctx, f.ownerLogin, access.PreassignRequest{Subject: "synthetic-holder", CustomRoleID: v.ID.String(), Scope: access.Scope{Kind: "fleet"}})
	if err != nil {
		t.Fatal(err)
	}
	checkBlocked := func() {
		t.Helper()
		if c, err := f.svc.List(f.ctx, f.ownerLogin); err != nil || len(c.Items) != 1 || !c.Items[0].InUse {
			t.Fatalf("assigned role not shown in use: %v, %v", c.Items, err)
		}
		for _, set := range [][]string{{"fleet.read"}, {"fleet.read", "audit.read", "access.read"}, {"fleet.read", "access.read"}} {
			if _, err := f.svc.Revise(f.ctx, f.ownerLogin, v.ID, v.Revision, customrole.Definition{Name: "Referenced reader", Capabilities: set}); !errors.Is(err, customrole.ErrInUse) {
				t.Fatalf("revise referenced set = %v, want in use", err)
			}
		}
		if _, err := f.svc.Retire(f.ctx, f.ownerLogin, v.ID, v.Revision); !errors.Is(err, customrole.ErrInUse) {
			t.Fatalf("retire referenced role = %v, want in use", err)
		}
		if f.events(v.ID) != 1 {
			t.Fatal("a refused mutation wrote a role fact")
		}
	}
	checkBlocked() // The preassigned user has never signed in.
	if err := accessService.ChangeLifecycle(f.ctx, f.ownerLogin, assigned.UserID, access.Disable); err != nil {
		t.Fatal(err)
	}
	checkBlocked() // A disabled holder can still be reinstated.
	v2, err := f.svc.Revise(f.ctx, f.ownerLogin, v.ID, v.Revision, customrole.Definition{Name: "Renamed reader", Capabilities: []string{"audit.read", "fleet.read"}})
	if err != nil || v2.Revision != 2 || v2.ID != v.ID {
		t.Fatalf("rename = %v, %v", v2, err)
	}
	f.audit(audit.CustomRoleUpdated, v2, `{"schemaVersion":1,"revision":2,"added":[],"removed":[]}`)
	if got, err := f.svc.Revise(f.ctx, f.ownerLogin, v.ID, v2.Revision, customrole.Definition{Name: "Renamed reader", Capabilities: []string{"fleet.read", "audit.read"}}); err != nil || got != v2 || f.events(v.ID) != 2 {
		t.Fatalf("no-op = %v, %v; want same revision and no audit", got, err)
	}
	if err := accessService.ChangeLifecycle(f.ctx, f.ownerLogin, assigned.UserID, access.Reinstate); err != nil {
		t.Fatal(err)
	}
	if err := accessService.ChangeLifecycle(f.ctx, f.ownerLogin, assigned.UserID, access.Remove); err != nil {
		t.Fatal(err)
	}
	v3, err := f.svc.Revise(f.ctx, f.ownerLogin, v.ID, v2.Revision, customrole.Definition{Name: "Renamed reader", Capabilities: []string{"access.read", "fleet.read"}})
	if err != nil || v3.Revision != 3 {
		t.Fatalf("revise with terminal holder = %v, %v", v3, err)
	}
	f.audit(audit.CustomRoleUpdated, v3, `{"schemaVersion":1,"revision":3,"added":["access.read"],"removed":["audit.read"]}`)
	if _, err := f.svc.Retire(f.ctx, f.ownerLogin, v.ID, v2.Revision); !errors.Is(err, customrole.ErrRevision) {
		t.Fatalf("retire at old revision = %v, want revision conflict", err)
	}
	v4, err := f.svc.Retire(f.ctx, f.ownerLogin, v.ID, v3.Revision)
	if err != nil || v4.Revision != 4 {
		t.Fatalf("retire = %v, %v", v4, err)
	}
	f.audit(audit.CustomRoleRetired, v4, `{"schemaVersion":1,"revision":4,"added":[],"removed":[]}`)
	if f.count(`SELECT count(*) FROM users u WHERE u.id=$1 AND u.removed_at IS NOT NULL AND NOT EXISTS (SELECT FROM access_assignments WHERE user_id=u.id)`, assigned.UserID) != 1 || f.events(v.ID) != 4 {
		t.Fatal("removed holder still has an assignment or retirement wrote extra facts")
	}
	var stored []string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=$1 ORDER BY capability)`, v.ID).Scan(&stored); err != nil || !slices.Equal(stored, []string{"access.read", "fleet.read"}) {
		t.Fatalf("retired stored capabilities = %v, %v", stored, err)
	}
}

func TestEmptyMappingProtectsCustomRole(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	v := f.create("Mapped reader", "fleet.read")
	f.exec(`INSERT INTO scim_groups(connection_id,external_group_id,display_name,created_at,updated_at) SELECT id,'empty','Empty',now(),now() FROM oidc_connections WHERE state='active'`)
	f.exec(`INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,custom_role_id,configured_by_user_id,created_at,updated_at,limited) SELECT connection_id,external_group_id,'custom',$1,$2,now(),now(),true FROM scim_groups WHERE external_group_id='empty'`, v.ID, f.owner)
	if _, err := f.svc.Revise(f.ctx, f.ownerLogin, v.ID, v.Revision, customrole.Definition{Name: "Mapped reader", Capabilities: []string{"fleet.read", "audit.read"}}); !errors.Is(err, customrole.ErrInUse) {
		t.Fatalf("revise empty mapping: %v", err)
	}
	if c, err := f.svc.List(f.ctx, f.ownerLogin); err != nil || len(c.Items) != 1 || !c.Items[0].InUse {
		t.Fatalf("mapped role not shown in use: %v, %v", c.Items, err)
	}
	if _, err := f.svc.Retire(f.ctx, f.ownerLogin, v.ID, v.Revision); !errors.Is(err, customrole.ErrInUse) {
		t.Fatalf("retire empty mapping: %v", err)
	}
}

func TestCopyRoleAndSwitchSelectedReferences(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	svc := access.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender())
	original := f.create("Original reader", "fleet.read")
	empty := access.Scope{Kind: "groups", DeviceGroupIDs: []string{}}
	person, err := svc.Preassign(f.ctx, f.ownerLogin, access.PreassignRequest{Subject: "selected", CustomRoleID: original.ID.String(), Scope: empty})
	if err != nil {
		t.Fatal(err)
	}
	list, err := f.svc.List(f.ctx, f.ownerLogin)
	if err != nil || len(list.Items) != 1 || list.Items[0].ID != original.ID || !slices.Equal(list.Items[0].Capabilities, []authz.Capability{authz.FleetRead}) {
		t.Fatalf("copy source: %+v %v", list, err)
	}
	clone := f.create("Copied reader", string(list.Items[0].Capabilities[0]), "audit.read")
	other := f.create("Other reader", "access.read")
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	p, err := access.ReadAssignments(f.ctx, tx, person.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	retained := access.RoleChoice{CustomRoleID: other.ID.String(), Scope: access.Scope{Kind: "fleet"}}
	set := func(choices ...access.RoleChoice) error {
		next, err := svc.SetAssignments(f.ctx, f.ownerLogin, person.UserID, access.AssignmentSet{ExpectedVersion: p.Version, Assignments: choices})
		if err == nil {
			p = next
		}
		return err
	}
	if err := set(retained, p.Assignments[0].RoleChoice); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Retire(f.ctx, f.ownerLogin, original.ID, original.Revision); !errors.Is(err, customrole.ErrInUse) {
		t.Fatalf("empty assignment: %v", err)
	}
	if err := set(retained, access.RoleChoice{CustomRoleID: other.ID.String(), Scope: empty}); !errors.Is(err, access.ErrInvalidInput) {
		t.Fatalf("duplicate custom role: %v", err)
	}
	var event uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT current_role_event_id FROM access_assignments WHERE user_id=$1 AND custom_role_id=$2`, person.UserID, other.ID).Scan(&event); err != nil {
		t.Fatal(err)
	}
	if err := set(access.RoleChoice{CustomRoleID: clone.ID.String(), Scope: empty}, retained); err != nil {
		t.Fatal(err)
	}
	if len(p.Assignments) != 2 || f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND ((custom_role_id=$2 AND limited) OR (custom_role_id=$3 AND NOT limited AND current_role_event_id=$4))`, person.UserID, clone.ID, other.ID, event) != 2 {
		t.Fatal("switch changed an unrelated reference or widened an empty limit")
	}
	if _, err := f.svc.Retire(f.ctx, f.ownerLogin, original.ID, original.Revision); err != nil {
		t.Fatal(err)
	}
	if err := set(retained, access.RoleChoice{CustomRoleID: original.ID.String(), Scope: empty}); !errors.Is(err, access.ErrInvalidInput) {
		t.Fatalf("restored retired reference: %v", err)
	}
}

type auditFailure struct{}

func (auditFailure) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("synthetic append failure")
}

func TestRoleDefinitionAndAuditCommitTogether(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)
	v := f.create("Atomic writer", "fleet.read")
	broken := customrole.NewService(f.h.ApplicationPool(), auditFailure{})
	def := customrole.Definition{Name: "Replacement reader", Capabilities: []string{"access.read"}}
	if _, err := broken.Revise(f.ctx, f.ownerLogin, v.ID, v.Revision, def); !errors.Is(err, customrole.ErrUnavailable) {
		t.Fatalf("revise without audit = %v, want unavailable", err)
	}
	if f.count(`SELECT count(*) FROM custom_roles WHERE id=$1 AND name='Atomic writer' AND revision=1 AND retired_at IS NULL`, v.ID) != 1 ||
		f.count(`SELECT count(*) FROM custom_role_capabilities WHERE role_id=$1 AND capability='fleet.read'`, v.ID) != 1 || f.events(v.ID) != 1 {
		t.Fatal("audit failure did not roll back the role and its capability delta")
	}
}

// An Owner's agent credential lists, creates, revises and retires custom roles
// without browser step-up, while expired, revoked, read-scoped and
// in-flight-revoked credentials are refused (#3336).
func TestCustomRolesByAnOwnersAgentCredential(t *testing.T) {
	f := start(t)
	agentUse := func(issuer uuid.UUID, op string) (context.Context, auth.Session) {
		t.Helper()
		token, use := uuid.New(), uuid.New()
		digest := sha256.Sum256([]byte(token.String()))
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'role agent',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{token, digest[:], issuer}},
			{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, []any{token}},
			{`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],$4,clock_timestamp())`, []any{use, issuer, token, op}},
		} {
			if _, err := f.h.ApplicationPool().Exec(f.ctx, stmt.sql, stmt.args...); err != nil {
				t.Fatal(err)
			}
		}
		session := auth.Session{UserID: issuer.String(), AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use}}
		ctx := auth.WithOperation(f.ctx, auth.Operation{Key: op, AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets()}}})
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), use), session
	}
	assertLinked := func(issuer, useID, roleID uuid.UUID) {
		t.Helper()
		if n := f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, useID, roleID); n != 1 {
			t.Fatalf("resource effect count for use %s = %d, want 1", useID, n)
		}
		if n := f.count(`SELECT count(*) FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id WHERE e.actor_user_id=$1 AND e.subject_id=$2 AND d.use_event_id=$3`, issuer, roleID, useID); n != 1 {
			t.Fatalf("domain event link count for use %s = %d, want 1", useID, n)
		}
	}

	createCtx, createGrant := agentUse(f.owner, "POST /api/v1/access/custom-roles")
	v1, err := f.svc.Create(createCtx, createGrant, customrole.Definition{Name: "Agent created", Capabilities: []string{"fleet.read"}})
	if err != nil {
		t.Fatalf("agent Create = %v", err)
	}
	assertLinked(f.owner, createGrant.AgentGrant.UseID, v1.ID)

	listCtx, listGrant := agentUse(f.owner, "GET /api/v1/access/custom-roles")
	cat, err := f.svc.List(listCtx, listGrant)
	if err != nil || len(cat.Items) != 1 || cat.Items[0].ID != v1.ID {
		t.Fatalf("agent List = %+v, %v", cat, err)
	}

	reviseCtx, reviseGrant := agentUse(f.owner, "POST /api/v1/access/custom-roles/{roleId}/revise")
	v2, err := f.svc.Revise(reviseCtx, reviseGrant, v1.ID, v1.Revision, customrole.Definition{Name: "Agent revised", Capabilities: []string{"fleet.read", "audit.read"}})
	if err != nil || v2.Revision != 2 {
		t.Fatalf("agent Revise = %+v, %v", v2, err)
	}
	assertLinked(f.owner, reviseGrant.AgentGrant.UseID, v2.ID)

	retireCtx, retireGrant := agentUse(f.owner, "POST /api/v1/access/custom-roles/{roleId}/retire")
	v3, err := f.svc.Retire(retireCtx, retireGrant, v2.ID, v2.Revision)
	if err != nil || v3.Revision != 3 {
		t.Fatalf("agent Retire = %+v, %v", v3, err)
	}
	assertLinked(f.owner, retireGrant.AgentGrant.UseID, v3.ID)

	// The same structural routes admit an Admin issuer, without changing attribution.
	adminID := uuid.New()
	f.seedUser(adminID, authz.Admin, nil)
	f.exec(`INSERT INTO oidc_identities (connection_id,issuer,subject,user_id)
		SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active'`, "admin-"+adminID.String(), adminID)
	adminCtx, adminGrant := agentUse(adminID, "POST /api/v1/access/custom-roles")
	adminRole, err := f.svc.Create(adminCtx, adminGrant, customrole.Definition{Name: "Admin role", Capabilities: []string{"fleet.read"}})
	if err != nil {
		t.Fatalf("Admin agent Create = %v", err)
	}
	assertLinked(adminID, adminGrant.AgentGrant.UseID, adminRole.ID)
	adminCtx, adminGrant = agentUse(adminID, "GET /api/v1/access/custom-roles")
	if got, err := f.svc.List(adminCtx, adminGrant); err != nil || len(got.Items) != 1 || got.Items[0].ID != adminRole.ID {
		t.Fatalf("Admin agent List = %+v, %v", got, err)
	}

	expCtx, expGrant := agentUse(f.owner, "POST /api/v1/access/custom-roles")
	f.exec(`UPDATE api_tokens SET created_at=clock_timestamp()-interval '1 hour', expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expGrant.AgentGrant.TokenID)
	if _, err := f.svc.Create(expCtx, expGrant, customrole.Definition{Name: "Expired role", Capabilities: []string{"fleet.read"}}); !errors.Is(err, customrole.ErrForbidden) {
		t.Fatalf("expired agent Create = %v, want forbidden", err)
	}

	read := auth.Session{UserID: f.owner.String(), ReadGrant: &auth.ReadGrant{TokenID: uuid.New(), UseID: uuid.New(), Scope: "fleet:read", Capability: authz.FleetRead}}
	if _, err := f.svc.List(f.ctx, read); !errors.Is(err, customrole.ErrForbidden) {
		t.Fatalf("read-grant List = %v, want forbidden", err)
	}

	// mutation=true locks the credential row through commit.
	lockCtx, lockGrant := agentUse(f.owner, "POST /api/v1/access/custom-roles")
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
		_, err := f.svc.Create(lockCtx, lockGrant, customrole.Definition{Name: "Locked role", Capabilities: []string{"fleet.read"}})
		lockResult <- err
	}()
	select {
	case err := <-lockResult:
		t.Fatalf("Create returned %v while token lock was held", err)
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := holder.Exec(f.ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, lockGrant.AgentGrant.TokenID); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-lockResult; !errors.Is(err, customrole.ErrForbidden) {
		t.Fatalf("Create after committed token revocation = %v, want forbidden", err)
	}
}

// Issue #84 AC1 and AC4: the six delegated script, software and device
// capabilities require their declared prerequisites, remain immutable while
// referenced apart from renaming, convey nothing when retired or incomplete,
// and never unlock full agent credential issuance.
func TestDelegatedScriptSoftwareAndDeviceVocabulary(t *testing.T) {
	f := start(t)
	f.confirm(f.ownerLogin, f.identity)

	cat, err := f.svc.List(f.ctx, f.ownerLogin)
	if err != nil {
		t.Fatalf("List = %v", err)
	}
	for _, want := range []authz.Capability{
		authz.ScriptsRun,
		authz.ScriptsManage,
		authz.SoftwareManage,
		authz.DeviceSecretsReveal,
		authz.MDMCommandsCancel,
		authz.DiagnosticsManage,
	} {
		if !slices.Contains(cat.Grantable, want) {
			t.Fatalf("catalog grantable capabilities missing %q: %v", want, cat.Grantable)
		}
	}

	// Missing prerequisites are rejected.
	for _, bad := range []struct {
		name string
		caps []string
	}{
		{"scripts.run without fleet.read", []string{"scripts.run"}},
		{"software.manage without fleet.read", []string{"software.manage"}},
		{"device-secrets.reveal without fleet.read", []string{"device-secrets.reveal"}},
		{"device.commands.cancel without fleet.read", []string{"device.commands.cancel"}},
		{"diagnostics.manage without fleet.read", []string{"diagnostics.manage"}},
		{"scripts.manage without scripts.run", []string{"fleet.read", "scripts.manage"}},
		{"scripts.manage without fleet.read", []string{"scripts.run", "scripts.manage"}},
	} {
		if _, err := f.svc.Create(f.ctx, f.ownerLogin, customrole.Definition{Name: bad.name, Capabilities: bad.caps}); !errors.Is(err, customrole.ErrInvalidSet) {
			t.Fatalf("Create(%s) = %v, want invalid set", bad.name, err)
		}
	}

	// Valid combinations succeed.
	swCaps := []string{"fleet.read", "software.manage", "operations.read", "operations.create"}
	validRoles := map[string]customrole.Version{}
	for name, caps := range map[string][]string{
		"Script runner":      {"fleet.read", "scripts.run"},
		"Script manager":     {"fleet.read", "scripts.run", "scripts.manage"},
		"Software manager":   swCaps,
		"Secret desk":        {"fleet.read", "device-secrets.reveal"},
		"Command canceller":  {"fleet.read", "device.commands.cancel"},
		"Diagnostics helper": {"fleet.read", "diagnostics.manage"},
	} {
		validRoles[name] = f.create(name, caps...)
	}

	accessSvc := access.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender())
	swRole := validRoles["Software manager"]
	assigned, err := accessSvc.Preassign(f.ctx, f.ownerLogin, access.PreassignRequest{
		Subject:      "custom-software-holder",
		CustomRoleID: swRole.ID.String(), Scope: access.Scope{Kind: "fleet"},
	})
	if err != nil {
		t.Fatalf("Preassign software manager = %v", err)
	}

	// Referenced role can be renamed, cannot change capabilities or retire.
	if _, err := f.svc.Revise(f.ctx, f.ownerLogin, swRole.ID, swRole.Revision, customrole.Definition{
		Name:         "Software manager",
		Capabilities: []string{"fleet.read", "software.manage"},
	}); !errors.Is(err, customrole.ErrInUse) {
		t.Fatalf("revise referenced software manager capabilities = %v, want in use", err)
	}
	if _, err := f.svc.Retire(f.ctx, f.ownerLogin, swRole.ID, swRole.Revision); !errors.Is(err, customrole.ErrInUse) {
		t.Fatalf("retire referenced software manager = %v, want in use", err)
	}
	renamed, err := f.svc.Revise(f.ctx, f.ownerLogin, swRole.ID, swRole.Revision, customrole.Definition{
		Name:         "Renamed software manager",
		Capabilities: swCaps,
	})
	if err != nil || renamed.ID != swRole.ID || renamed.Revision != 2 {
		t.Fatalf("rename referenced software manager = %+v, %v", renamed, err)
	}

	// Full agent credential issuance remains separate from software.manage.
	swSession := auth.Session{ID: uuid.NewString(), UserID: assigned.UserID, Scope: authz.GeneralSession}
	tok, csrf := sha256.Sum256([]byte("sw-tok")), sha256.Sum256([]byte("sw-csrf"))
	f.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		swSession.ID, assigned.UserID, tok[:], csrf[:])
	testdb.SignIn(f.ctx, t, f.h.ApplicationPool(), swSession.ID)
	tokenSvc, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tokenSvc.Mint(f.ctx, swSession, apitoken.MintInput{
		Name:      "Attempted agent token",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("custom software manager Mint(agent:operations) = %v, want forbidden", err)
	}

	// Retired and incomplete roles convey no new capabilities and cannot be assigned.
	retiredRole, err := f.svc.Retire(f.ctx, f.ownerLogin, validRoles["Diagnostics helper"].ID, validRoles["Diagnostics helper"].Revision)
	if err != nil {
		t.Fatalf("Retire unused role = %v", err)
	}
	if _, err := accessSvc.Preassign(f.ctx, f.ownerLogin, access.PreassignRequest{
		Subject:      "retired-holder",
		CustomRoleID: retiredRole.ID.String(), Scope: access.Scope{Kind: "fleet"},
	}); err == nil {
		t.Fatal("Preassign accepted a retired custom role")
	}

	incompleteRoleID := uuid.New()
	f.exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Incomplete scripts',1,$2,clock_timestamp(),$2,clock_timestamp())`, incompleteRoleID, f.owner)
	f.exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read'),($1,'scripts.manage')`, incompleteRoleID)
	if _, err := accessSvc.Preassign(f.ctx, f.ownerLogin, access.PreassignRequest{
		Subject:      "incomplete-holder",
		CustomRoleID: incompleteRoleID.String(), Scope: access.Scope{Kind: "fleet"},
	}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("Preassign(incomplete custom role) = %v, want forbidden", err)
	}
	// Even if a holder row references an incomplete or retired role directly,
	// effective capability resolution drops missing-prerequisite capabilities and
	// retired roles yield nothing.
	for _, tc := range []struct {
		name   string
		roleID uuid.UUID
		absent authz.Capability
	}{
		{"incomplete scripts.manage", incompleteRoleID, authz.ScriptsManage},
		{"retired diagnostics.manage", retiredRole.ID, authz.DiagnosticsManage},
	} {
		userID, sid := uuid.New(), uuid.New()
		t1, c1 := sha256.Sum256([]byte("t:"+sid.String())), sha256.Sum256([]byte("c:"+sid.String()))
		f.seedUser(userID, authz.Custom, tc.roleID)
		f.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
			sid, userID, t1[:], c1[:])
		testdb.SignIn(f.ctx, t, f.h.ApplicationPool(), sid)
		var principal auth.Principal
		if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			now, err := store.DatabaseNow(f.ctx, tx)
			if err != nil {
				return err
			}
			principal, err = auth.ResolveSessionPrincipal(f.ctx, tx, userID, sid, now, auth.LockNone)
			return err
		}); err != nil {
			t.Fatalf("%s: ResolveSessionPrincipal = %v", tc.name, err)
		}
		if principal.HasCompleteCapability(tc.absent) {
			t.Fatalf("%s: unexpectedly conveyed %s", tc.name, tc.absent)
		}
	}
}
