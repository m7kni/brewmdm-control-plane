package scim

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Directory-provisioning proofs for #1667 (slice 2 of #1656): SCIM-first
// creation, sign-in-first adoption, the lifecycle and the namespace scoping.

type directory struct {
	t          *testing.T
	ctx        context.Context
	h          *testdb.Harness
	svc        *Service
	actor      Actor
	owner      uuid.UUID
	connection uuid.UUID
	issuer     string
}

func newDirectory(t *testing.T) *directory {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	h := scimHarness(t)
	credential, _, _ := seedOIDCIdentityOnly(ctx, t, h, "operator", "seed-subject")
	d := &directory{t: t, ctx: ctx, h: h, owner: credential, actor: Actor{CredentialID: credential.String()}}
	d.exec("INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,sha256('directory-test'),'active',clock_timestamp())", credential)
	d.row("SELECT id,issuer FROM oidc_connections WHERE state='active'", &d.connection, &d.issuer)
	svc, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	d.svc = svc
	return d
}

func (d *directory) exec(sql string, args ...any) {
	d.t.Helper()
	if _, err := d.h.ApplicationPool().Exec(d.ctx, sql, args...); err != nil {
		d.t.Fatalf("%s: %v", sql, err)
	}
}

func (d *directory) row(sql string, dest ...any) {
	d.t.Helper()
	if err := d.h.ApplicationPool().QueryRow(d.ctx, sql).Scan(dest...); err != nil {
		d.t.Fatalf("%s: %v", sql, err)
	}
}

func (d *directory) count(sql string, args ...any) int {
	d.t.Helper()
	var n int
	if err := d.h.ApplicationPool().QueryRow(d.ctx, sql, args...).Scan(&n); err != nil {
		d.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func (d *directory) upsert(subject string) (User, error) {
	return d.svc.UpsertUser(d.ctx, d.actor, User{ExternalID: subject, UserName: subject + "@example.test", Active: true})
}

func (d *directory) mustUpsert(subject string) User {
	d.t.Helper()
	user, err := d.upsert(subject)
	if err != nil {
		d.t.Fatalf("upsert %s: %v", subject, err)
	}
	return user
}

// userOf returns the local actor a SCIM identity manages.
func (d *directory) userOf(scimID string) uuid.UUID {
	d.t.Helper()
	var id uuid.UUID
	if err := d.h.ApplicationPool().QueryRow(d.ctx, "SELECT user_id FROM scim_identities WHERE id=$1", scimID).Scan(&id); err != nil {
		d.t.Fatal(err)
	}
	return id
}

// signedInUser seeds the actor and identity an earlier sign-in, or an Access
// assignment, left behind in the active namespace.
func (d *directory) signedInUser(subject, role, source string) uuid.UUID {
	d.t.Helper()
	user := uuid.New()
	d.exec("WITH person AS (INSERT INTO users(id) VALUES ($1) RETURNING id) INSERT INTO access_assignments(user_id,role,role_source,limited) SELECT id,$2,NULLIF($3,''),false FROM person", user, role, source)
	d.exec("INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) VALUES ($1,$2,$3,$4)", d.connection, d.issuer, subject, user)
	return user
}

func (d *directory) role(user uuid.UUID) (role *string, source *string, state string) {
	d.t.Helper()
	if err := d.h.ApplicationPool().QueryRow(d.ctx, "SELECT a.role,a.role_source,u.state FROM users u LEFT JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1", user).Scan(&role, &source, &state); err != nil {
		d.t.Fatal(err)
	}
	return role, source, state
}

func (d *directory) wantRole(user uuid.UUID, want ...string) {
	d.t.Helper()
	if len(want) == 1 && want[0] == "" {
		want = nil
	}
	var got []string
	if err := d.h.ApplicationPool().QueryRow(d.ctx, `SELECT ARRAY(SELECT role FROM access_assignments WHERE user_id=$1 AND role_source='scim' ORDER BY role COLLATE "C")`, user).Scan(&got); err != nil {
		d.t.Fatal(err)
	}
	if !slices.Equal(got, want) || d.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1`, user) != len(want) {
		d.t.Fatalf("directory roles = %v, want only %v", got, want)
	}
	if len(want) == 0 && d.count(`SELECT count(*) FROM scim_identities WHERE user_id=$1`, user) != 1 {
		d.t.Fatal("roleless directory member lost its binding")
	}
}

func (d *directory) mapping(group, role string) {
	d.t.Helper()
	d.exec("INSERT INTO scim_group_role_mappings (connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at) VALUES ($1,$2,$3,$4,clock_timestamp(),clock_timestamp())", d.connection, group, role, d.owner)
}

func (d *directory) members(group string, scimIDs ...string) {
	d.t.Helper()
	if _, err := d.svc.ReplaceGroup(d.ctx, d.actor, Group{ID: group, DisplayName: group, Members: scimIDs}); err != nil {
		d.t.Fatalf("replace group %s: %v", group, err)
	}
}

func (d *directory) session(user uuid.UUID) uuid.UUID {
	d.t.Helper()
	bindSCIMConnection(d.ctx, d.t, d.h)
	id := uuid.New()
	d.exec("INSERT INTO sessions (id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) SELECT $1::uuid,$2::uuid,'general',i.id,sha256(convert_to('t'||$1::uuid::text,'UTF8')),sha256(convert_to('c'||$1::uuid::text,'UTF8')),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours' FROM oidc_identities i WHERE i.user_id=$2 AND i.connection_id=$3", id, user, d.connection)
	return id
}

func (d *directory) token(user uuid.UUID, scope string) uuid.UUID {
	d.t.Helper()
	id := uuid.New()
	d.exec("INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1::uuid,'automation',sha256(convert_to($1::uuid::text,'UTF8')),$2,clock_timestamp(),clock_timestamp()+interval '1 day')", id, user)
	d.exec("INSERT INTO api_token_scopes (token_id,scope) VALUES ($1,$2)", id, scope)
	return id
}

func (d *directory) tokenRevoked(id uuid.UUID) bool {
	return d.count("SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NOT NULL", id) == 1
}

func (d *directory) sessionLive(id uuid.UUID) bool {
	return d.count("SELECT count(*) FROM sessions WHERE id=$1 AND revoked_at IS NULL", id) == 1
}

// canOperate asks the real session authority whether an existing session holds
// a capability that only Operator and Admin carry. It reads the user's current
// role, never a role copied into the session.
func (d *directory) canOperate(user, session uuid.UUID) bool {
	d.t.Helper()
	tx, err := d.h.ApplicationPool().Begin(d.ctx)
	if err != nil {
		d.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(d.ctx) }()
	err = auth.RequireSessionCapability(d.ctx, tx, user, session, time.Now(), authz.OperationsCreate)
	if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
		d.t.Fatalf("session authority: %v", err)
	}
	return err == nil
}

func TestSCIMFirstProvisionsOneActorBeforeFirstLogin(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	before := d.count("SELECT count(*) FROM users")
	saved, err := d.upsert("first-login-subject")
	if err != nil {
		t.Fatalf("SCIM-first upsert for a subject with no OIDC identity: %v", err)
	}
	if d.count("SELECT count(*) FROM users") != before+1 {
		t.Fatal("SCIM-first did not create exactly one actor")
	}
	user := d.userOf(saved.ID)
	role, source, state := d.role(user)
	if role != nil || source != nil || state != "active" || d.count(`SELECT count(*) FROM scim_identities WHERE user_id=$1`, user) != 1 {
		t.Fatalf("created actor role=%v source=%v state=%s, want an active actor with no role from the scim source", role, source, state)
	}
	if d.count("SELECT count(*) FROM oidc_identities WHERE user_id=$1 AND connection_id=$2 AND issuer=$3 AND subject='first-login-subject' AND state='active'", user, d.connection, d.issuer) != 1 {
		t.Fatal("no OIDC identity in the active namespace with the externalId as its exact subject")
	}
	if d.count("SELECT count(*) FROM scim_identities WHERE id=$1 AND connection_id=$2 AND oidc_issuer=$3 AND oidc_subject='first-login-subject' AND active", saved.ID, d.connection, d.issuer) != 1 {
		t.Fatal("SCIM identity is not bound to the active namespace's identity")
	}
	if d.count("SELECT count(*) FROM audit_events WHERE event_type='scim.user.provisioned' AND subject_id=$1 AND data->>'origin'='created' AND data->>'scimCredentialId'=$2", user, d.actor.CredentialID) != 1 {
		t.Fatal("SCIM-first creation is not audited once")
	}
	// A replay changes nothing.
	if _, err := d.upsert("first-login-subject"); err != nil || d.count("SELECT count(*) FROM users") != before+1 {
		t.Fatalf("replay = %v, users=%d", err, d.count("SELECT count(*) FROM users"))
	}
}

func TestSCIMFirstRefusesTheReservedSubjectAndATombstoneWithAConflict(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.exec("INSERT INTO oidc_emergency_selectors (connection_id,subject,claim_name,generation,updated_at) VALUES ($1,'reserved-subject','emergency',1,clock_timestamp())", d.connection)
	users := d.count("SELECT count(*) FROM users")
	if _, err := d.upsert("reserved-subject"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reserved emergency subject = %v, want a SCIM conflict (never unavailable)", err)
	}
	removed := uuid.New()
	d.exec("INSERT INTO users (id,state,disabled_at,removed_at) VALUES ($1,'disabled',clock_timestamp(),clock_timestamp())", removed)
	d.exec("INSERT INTO oidc_identities (connection_id,issuer,subject,user_id,state,disabled_at) VALUES ($1,$2,'removed-subject',$3,'disabled',clock_timestamp())", d.connection, d.issuer, removed)
	if _, err := d.upsert("removed-subject"); !errors.Is(err, ErrConflict) {
		t.Fatalf("removed tombstone = %v, want a SCIM conflict", err)
	}
	if _, _, state := d.role(removed); state != "disabled" {
		t.Fatal("a tombstone was reinstated")
	}
	if d.count("SELECT count(*) FROM users") != users+1 || d.count("SELECT count(*) FROM scim_identities") != 0 {
		t.Fatal("a refused upsert left a user or SCIM identity behind")
	}
	if d.count("SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='user.upsert' AND outcome='refused'") != 2 {
		t.Fatal("refusals are not audited")
	}
}

func TestSCIMNeverLinksByUserNameOrAddress(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	first := d.mustUpsert("ada-subject")
	// A different subject presenting the same userName, and one whose userName
	// is another actor's subject, each become their own actor.
	second, err := d.svc.UpsertUser(d.ctx, d.actor, User{ExternalID: "other-subject", UserName: "ada-subject@example.test", Active: true})
	if err != nil {
		t.Fatalf("colliding userName: %v", err)
	}
	third, err := d.svc.UpsertUser(d.ctx, d.actor, User{ExternalID: "third-subject", UserName: "ada-subject", Active: true})
	if err != nil {
		t.Fatalf("userName equal to another subject: %v", err)
	}
	seen := map[uuid.UUID]bool{}
	for _, saved := range []User{first, second, third} {
		seen[d.userOf(saved.ID)] = true
	}
	if len(seen) != 3 {
		t.Fatalf("distinct actors = %d, want 3: nothing links by address", len(seen))
	}
	if d.count("SELECT count(*) FROM oidc_identities WHERE subject IN ('ada-subject','other-subject','third-subject')") != 3 {
		t.Fatal("each externalId must be its own exact subject")
	}
}

func TestSignInFirstIdentityIsAdoptedByTheFirstSCIMUpsert(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	user := d.signedInUser("signed-in-subject", "auditor", "jit")
	session, token := d.session(user), d.token(user, "fleet-config:export")
	users := d.count("SELECT count(*) FROM users")
	saved := d.mustUpsert("signed-in-subject")
	if d.userOf(saved.ID) != user || d.count("SELECT count(*) FROM users") != users {
		t.Fatal("adoption must keep the existing actor and create no second one")
	}
	// No mapped group: the role is recomputed from mappings, so none remains,
	// and the session and token the old role carried end with it.
	d.wantRole(user, "")
	if d.sessionLive(session) || !d.tokenRevoked(token) {
		t.Fatal("losing the role through adoption left a session or token live")
	}
	if d.count("SELECT count(*) FROM audit_events WHERE event_type='scim.user.provisioned' AND subject_id=$1 AND data->>'origin'='adopted'", user) != 1 {
		t.Fatal("adoption is not audited")
	}
	// Mapped membership now grants the role, replacing a custom role.
	custom := uuid.New()
	d.exec("INSERT INTO custom_roles (id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES ($1,'Readers',1,$2,clock_timestamp(),$2,clock_timestamp())", custom, d.owner)
	d.exec("INSERT INTO custom_role_capabilities (role_id,capability) VALUES ($1,'fleet.read')", custom)
	d.exec("INSERT INTO access_assignments(user_id,role,custom_role_id,limited) VALUES ($1,'custom',$2,false)", user, custom)
	d.mapping("auditors", "auditor")
	d.members("auditors", saved.ID)
	d.wantRole(user, "auditor")
	if d.count("SELECT count(*) FROM access_assignments WHERE user_id=$1 AND custom_role_id IS NULL", user) != 1 {
		t.Fatal("the mapped built-in role did not replace the custom role")
	}
}

func TestSCIMCannotTakeOverOrChangeAnOwnerOrALocallyDisabledActor(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	owner := d.signedInUser("owner-subject", "owner", "local")
	if _, err := d.upsert("owner-subject"); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("Owner takeover = %v, want ErrLastOwner", err)
	}
	if role, source, _ := d.role(owner); role == nil || *role != "owner" || source == nil || *source != "local" || d.count("SELECT count(*) FROM scim_identities") != 0 {
		t.Fatal("a refused takeover changed the Owner or bound a SCIM identity")
	}
	disabled := d.signedInUser("disabled-subject", "operator", "local")
	d.exec("UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1", disabled)
	d.exec("UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1", disabled)
	if _, err := d.upsert("disabled-subject"); !errors.Is(err, ErrConflict) {
		t.Fatalf("takeover of a locally disabled actor = %v, want a conflict: it needs an explicit local reinstatement", err)
	}
	if _, _, state := d.role(disabled); state != "disabled" {
		t.Fatal("a first SCIM upsert reinstated a locally disabled actor")
	}
}

func TestConcurrentSCIMCreatesYieldOneActorAndOneIdentity(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	users := d.count("SELECT count(*) FROM users")
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.upsert("raced-subject")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent create: %v", err)
		}
	}
	if d.count("SELECT count(*) FROM users") != users+1 ||
		d.count("SELECT count(*) FROM oidc_identities WHERE subject='raced-subject'") != 1 ||
		d.count("SELECT count(*) FROM scim_identities WHERE external_id='raced-subject'") != 1 {
		t.Fatal("concurrent SCIM creates did not converge on one actor, one identity and one SCIM identity")
	}
}

func TestDirectoryRoleLifecycle(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.mapping("admins", "admin")
	d.mapping("operators", "operator")
	d.mapping("auditors", "auditor")
	saved := d.mustUpsert("member-subject")
	user := d.userOf(saved.ID)
	d.wantRole(user, "")
	if d.count("SELECT count(*) FROM sessions WHERE user_id=$1", user) != 0 {
		t.Fatal("a user with no mapped group holds a session (#1589)")
	}
	// Every distinct match counts, including roles below Admin.
	d.members("auditors", saved.ID)
	d.wantRole(user, "auditor")
	session := d.session(user)
	if d.canOperate(user, session) {
		t.Fatal("an Auditor session holds an Operator permission")
	}
	d.members("operators", saved.ID)
	d.wantRole(user, "auditor", "operator")
	d.members("admins", saved.ID)
	d.wantRole(user, "admin", "auditor", "operator")
	d.mustUpsert("member-subject")
	d.wantRole(user, "admin", "auditor", "operator")
	if !d.canOperate(user, session) {
		t.Fatal("the existing session does not carry the mapped role")
	}
	apply, export := d.token(user, "fleet-config:apply"), d.token(user, "fleet:read")
	// Reducing the role revokes disallowed scopes and leaves the session with
	// the reduced role, never a stale permission.
	if err := d.svc.DeleteGroup(d.ctx, d.actor, "admins"); err != nil {
		t.Fatal(err)
	}
	d.wantRole(user, "auditor", "operator")
	if !d.canOperate(user, session) || d.tokenRevoked(export) {
		t.Fatal("losing Admin revoked surviving authority")
	}
	d.members("operators")
	d.wantRole(user, "auditor")
	if d.canOperate(user, session) {
		t.Fatal("an existing session kept Operator permission after the role was reduced")
	}
	if !d.sessionLive(session) {
		t.Fatal("a role reduction that keeps a role must not end the session")
	}
	if !d.tokenRevoked(apply) || d.tokenRevoked(export) {
		t.Fatalf("token scopes after reduction: apply revoked=%t export revoked=%t, want only the disallowed scope revoked", d.tokenRevoked(apply), d.tokenRevoked(export))
	}
	// Losing the last mapped group leaves no console role and ends the
	// session and the remaining token.
	d.members("auditors")
	d.wantRole(user, "")
	if d.sessionLive(session) || !d.tokenRevoked(export) {
		t.Fatal("losing the last group left a session or token live")
	}
	if d.count("SELECT count(*) FROM audit_events WHERE event_type='scim.user.role-changed' AND subject_id=$1", user) < 4 {
		t.Fatal("role changes are not audited")
	}
}

// The mounted-route proof of the same property is in internal/httpapi
// (TestDeactivationEndsAuthorityAndOnlyAnExplicitActiveUpdateReactivates).
func TestDeactivationLifecycleInTheService(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.mapping("admins", "admin")
	d.mapping("auditors", "auditor")
	saved := d.mustUpsert("lifecycle-subject")
	user := d.userOf(saved.ID)
	d.members("admins", saved.ID)
	session, token := d.session(user), d.token(user, "fleet-config:apply")
	if err := d.svc.DeactivateUser(d.ctx, d.actor, saved.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, state := d.role(user); state != "disabled" || d.sessionLive(session) || !d.tokenRevoked(token) {
		t.Fatal("deactivation left the account, a session or a token live")
	}
	// The provider drops the group while the user is inactive. Group activity
	// never reactivates anyone.
	d.members("admins")
	if _, _, state := d.role(user); state != "disabled" {
		t.Fatal("a group change reactivated a deactivated user")
	}
	if _, err := d.svc.ReplaceGroup(d.ctx, d.actor, Group{ID: "auditors", DisplayName: "auditors", Members: []string{saved.ID}}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("adding a deactivated user to a group = %v, want it refused", err)
	}
	// An update without an explicit active keeps the user deactivated.
	if kept, err := d.svc.UpsertUser(d.ctx, d.actor, User{ExternalID: "lifecycle-subject", UserName: "renamed@example.test"}); err != nil || kept.Active {
		t.Fatalf("an attribute update of a deactivated user = %+v, %v, want it kept inactive", kept, err)
	}
	if _, _, state := d.role(user); state != "disabled" {
		t.Fatal("an attribute update reactivated a deactivated user")
	}
	reactivated := d.mustUpsert("lifecycle-subject")
	if !reactivated.Active {
		t.Fatal("explicit active update did not reactivate")
	}
	// Reactivation restores only the currently mapped role (none now), never
	// the role held at deactivation, a revoked token or an ended session.
	d.wantRole(user, "")
	if _, _, state := d.role(user); state != "active" || !d.tokenRevoked(token) || d.sessionLive(session) {
		t.Fatal("reactivation must restore only the currently mapped role, never a revoked token or session")
	}
	d.members("auditors", saved.ID)
	d.wantRole(user, "auditor")
	// A local Access disable of a SCIM-managed user is reinstated by the next
	// explicit SCIM active update.
	d.exec("UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1", user)
	d.exec("UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1", user)
	d.mustUpsert("lifecycle-subject")
	if _, _, state := d.role(user); state != "active" {
		t.Fatal("a SCIM-managed user disabled locally was not reinstated by an explicit active update")
	}
	// A removed tombstone is terminal even for a SCIM-managed user.
	d.exec("UPDATE users SET state='disabled',disabled_at=clock_timestamp(),removed_at=clock_timestamp() WHERE id=$1", user)
	if _, err := d.upsert("lifecycle-subject"); !errors.Is(err, ErrConflict) {
		t.Fatalf("SCIM over a removed tombstone = %v, want a conflict", err)
	}
}

// secondNamespace replaces the active namespace the way a deployment apply
// does (a new client under the same issuer) and returns its connection.
func (d *directory) secondNamespace() uuid.UUID {
	d.t.Helper()
	tx, err := d.h.ApplicationPool().Begin(d.ctx)
	if err != nil {
		d.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(d.ctx) }()
	if err := d.replaceNamespaceIn(tx); err != nil {
		d.t.Fatal(err)
	}
	if err := tx.Commit(d.ctx); err != nil {
		d.t.Fatal(err)
	}
	var next uuid.UUID
	d.row("SELECT id FROM oidc_connections WHERE state='active'", &next)
	d.rotateCredential()
	return next
}

func (d *directory) replaceNamespaceIn(tx pgx.Tx) error {
	if _, err := tx.Exec(d.ctx, "UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()"); err != nil {
		return err
	}
	_, err := tx.Exec(d.ctx, "INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest) SELECT issuer,'replacement-client',client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,false,1,config_digest FROM oidc_connections WHERE id=$1", d.connection)
	return err
}

// rotateCredential issues the active namespace a new bearer, as an Owner does
// after a replacement: the old credential never writes into the new namespace.
func (d *directory) rotateCredential() {
	d.t.Helper()
	credential := uuid.New()
	d.exec("UPDATE scim_bearer_credentials SET state='retired',retired_at=clock_timestamp() WHERE state='active'")
	d.exec("INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at,connection_id) SELECT $1::uuid,sha256(convert_to($1::uuid::text,'UTF8')),'active',clock_timestamp(),id FROM oidc_connections WHERE state='active'", credential)
	d.actor = Actor{CredentialID: credential.String()}
}

func TestSCIMReadsAndWritesAreScopedToTheActiveNamespace(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.mapping("shared-group", "admin")
	old := d.mustUpsert("shared-subject")
	oldUser := d.userOf(old.ID)
	d.members("shared-group", old.ID)
	oldConnection := d.connection
	d.wantRole(oldUser, "admin")

	d.connection = d.secondNamespace()
	// Old resource ids are invisible and immutable through every route.
	if users, err := d.svc.ListUsers(d.ctx, "", false); err != nil || len(users) != 0 {
		t.Fatalf("list users = %v, %v, want none", users, err)
	}
	if groups, err := d.svc.ListGroups(d.ctx, "", false); err != nil || len(groups) != 0 {
		t.Fatalf("list groups = %v, %v, want none", groups, err)
	}
	if _, err := d.svc.GetUser(d.ctx, old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get old user = %v", err)
	}
	if _, err := d.svc.GetGroup(d.ctx, "shared-group"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get old group = %v", err)
	}
	if err := d.svc.DeactivateUser(d.ctx, d.actor, old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deactivate old user = %v", err)
	}
	if _, err := d.svc.ReplaceGroup(d.ctx, d.actor, Group{ID: "shared-group", DisplayName: "x", Members: []string{old.ID}}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("replace group with a member from the old namespace = %v", err)
	}
	if err := d.svc.DeleteGroup(d.ctx, d.actor, "shared-group"); err != nil {
		t.Fatalf("delete of a group that does not exist in this namespace = %v", err)
	}
	if d.count("SELECT count(*) FROM scim_groups WHERE connection_id=$1 AND external_group_id='shared-group'", oldConnection) != 1 ||
		d.count("SELECT count(*) FROM scim_group_memberships WHERE connection_id=$1", oldConnection) != 1 {
		t.Fatal("a write in the new namespace removed historical directory rows")
	}
	// The same externalId, subject and group id exist again without
	// colliding, correlating or inheriting the old mapping.
	current := d.mustUpsert("shared-subject")
	currentUser := d.userOf(current.ID)
	if currentUser == oldUser || current.ID == old.ID {
		t.Fatal("the new namespace correlated the old namespace's actor")
	}
	d.wantRole(currentUser, "")
	d.mapping("shared-group", "auditor")
	d.members("shared-group", current.ID)
	d.wantRole(currentUser, "auditor")
	d.wantRole(oldUser, "admin")
	// Neither the old role mapping nor group is reached by the new group.
	if d.count("SELECT count(*) FROM scim_group_role_mappings WHERE external_group_id='shared-group'") != 2 {
		t.Fatal("each namespace keeps its own mapping row")
	}
}

func TestSCIMNamespaceIsEnforcedByTheDatabase(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	d.mustUpsert("constrained-subject")
	other := d.secondNamespace()
	user := uuid.New()
	d.exec("INSERT INTO users (id) VALUES ($1)", user)
	identity := uuid.New()
	d.exec("INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id) VALUES ($1,$2,$3,'constrained-subject',$4)", identity, other, d.issuer, user)
	insert := func(connection uuid.UUID, external string) error {
		_, err := d.h.ApplicationPool().Exec(d.ctx, "INSERT INTO scim_identities (id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,$2,$3,'n',$4,$5,$6,'constrained-subject',true,now(),now())", uuid.New(), connection, external, user, identity, d.issuer)
		return err
	}
	if err := insert(d.connection, "constrained-subject"); err == nil {
		t.Fatal("a SCIM identity bound an OIDC identity of another namespace")
	}
	if err := insert(other, "constrained-subject"); err != nil {
		t.Fatalf("the same externalId and subject must be allowed in a new namespace: %v", err)
	}
	if _, err := d.h.ApplicationPool().Exec(d.ctx, "INSERT INTO scim_identities (id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,$2,'constrained-subject','n',$3,$4,$5,'x',true,now(),now())", uuid.New(), other, uuid.New(), uuid.New(), d.issuer); err == nil {
		t.Fatal("a duplicate externalId in one namespace was admitted")
	}
}
