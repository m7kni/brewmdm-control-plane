package schema_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The role-less user step (#1589) is migration 155, applied to the exact
// schema its predecessor produced. Renumbering the step at landing updates
// these two constants with it.
const (
	rolelessUserMigrationID         = "155"
	rolelessUserSnapshotPredecessor = "7423a1589aad3ac095aeca5286a2220186afd292a85d843df67d285cdc492e25"
)

// A user may hold no role. Upgrading equals a fresh install, the predecessor
// refuses a role-less user, and afterwards the database refuses a general
// session for one and admits a SCIM role-removal audit event only for a
// subject that holds no role.
func TestRolelessUserMigrationAdmitsNoRoleAndRefusesItASession(t *testing.T) {
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == rolelessUserMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", rolelessUserMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != rolelessUserSnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, rolelessUserSnapshotPredecessor)
	}
	ctx := t.Context()
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	wantViolation := func(t *testing.T, err error, code, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code || (constraint != "" && pgErr.ConstraintName != constraint) {
			t.Fatalf("error = %v; want %s %s", err, code, constraint)
		}
	}
	// The predecessor has no such user.
	_, err := migration.Exec(ctx, `INSERT INTO users(id,state) VALUES($1,'active')`, uuid.New())
	wantViolation(t, err, "23502", "")

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}

	roleless, mapped, credential := uuid.New(), uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,state) VALUES($1,'active')`, roleless); err != nil {
		t.Fatalf("role-less user refused: %v", err)
	}
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'operator','active')`, mapped); err != nil {
		t.Fatal(err)
	}
	// A role of 'custom' still needs its custom role, and a custom role id
	// still needs the role.
	_, err = migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'custom','active')`, uuid.New())
	wantViolation(t, err, "23514", "users_custom_role_check")

	insertSession := func(user uuid.UUID, scope string) error {
		_, err := app.Exec(ctx, `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,sha256(gen_random_uuid()::text::bytea),sha256(gen_random_uuid()::text::bytea),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, user, scope)
		return err
	}
	if err := insertSession(mapped, "general"); err != nil {
		t.Fatalf("session for a user with a role refused: %v", err)
	}
	wantViolation(t, insertSession(roleless, "general"), "23514", "sessions_user_role_check")

	insertRoleChange := func(subject uuid.UUID, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('scim.user.role-changed',$1,clock_timestamp(),$2::jsonb)`, subject, data)
		return err
	}
	removal := `{"scimCredentialId":"` + credential.String() + `"}`
	named := `{"role":"operator","scimCredentialId":"` + credential.String() + `"}`
	if err := insertRoleChange(roleless, removal); err != nil {
		t.Fatalf("role removal for a role-less subject refused: %v", err)
	}
	if err := insertRoleChange(mapped, named); err != nil {
		t.Fatalf("role change to the subject's role refused: %v", err)
	}
	wantViolation(t, insertRoleChange(mapped, removal), "23514", "audit_events_scim_role")
	wantViolation(t, insertRoleChange(roleless, named), "23514", "audit_events_scim_role")
	wantViolation(t, insertRoleChange(roleless, `{"role":null,"scimCredentialId":"`+credential.String()+`"}`), "23514", "audit_events_scim_role")
	wantViolation(t, insertRoleChange(roleless, `{"scimCredentialId":"`+credential.String()+`","extra":"x"}`), "23514", "audit_events_scim_provisioning_check")
	wantViolation(t, insertRoleChange(roleless, `{}`), "23514", "audit_events_scim_provisioning_check")
}

// Existing databases hold the fallback role the old recompute wrote. The step
// reconciles it once: an unmapped SCIM user who is not an Owner loses the role,
// the sessions and every token or agent grant; a mapped user and an Owner are
// untouched.
func TestRolelessUserMigrationReconcilesTheOldFallbackRole(t *testing.T) {
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == rolelessUserMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", rolelessUserMigrationID)
	}
	ctx := t.Context()
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, predecessor)
	pool := h.MigrationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}
	owner, unmapped, mapped, plain := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	credential, connection := uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES ($1,'owner','active'),($2,'auditor','active'),($3,'operator','active'),($4,'auditor','active')`, owner, unmapped, mapped, plain)
	exec(`INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,state,created_at,updated_at) VALUES (true,$1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,sha256('c'),'active',clock_timestamp(),clock_timestamp())`, connection)
	exec(`INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,sha256('scim'),'active',clock_timestamp())`, credential)
	exec(`INSERT INTO scim_group_role_mappings (external_group_id,role,configured_by_user_id,created_at,updated_at) VALUES ('ops','operator',$1,clock_timestamp(),clock_timestamp())`, owner)
	exec(`INSERT INTO scim_groups (external_group_id,display_name,created_at,updated_at) VALUES ('ops','Ops',clock_timestamp(),clock_timestamp())`)
	scimUsers := map[uuid.UUID]string{unmapped: "unmapped", mapped: "mapped"}
	identities := map[uuid.UUID]uuid.UUID{}
	for user, subject := range scimUsers {
		oidcID, scimID := uuid.New(), uuid.New()
		identities[user] = scimID
		exec(`INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) VALUES ($1,$2,'https://issuer.example.test',$3,$4,'active',clock_timestamp())`, oidcID, connection, subject, user)
		exec(`INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,$2,$2,$3,$4,'https://issuer.example.test',$2,true,clock_timestamp(),clock_timestamp())`, scimID, subject, user, oidcID)
	}
	exec(`INSERT INTO scim_group_memberships (external_group_id,scim_identity_id,created_at) VALUES ('ops',$1,clock_timestamp())`, identities[mapped])
	tokens := map[uuid.UUID]uuid.UUID{}
	for _, user := range []uuid.UUID{owner, unmapped, mapped, plain} {
		token, session := uuid.New(), uuid.New()
		tokens[user] = token
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',sha256(gen_random_uuid()::text::bytea),sha256(gen_random_uuid()::text::bytea),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, session, user)
		exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1,'token',sha256(gen_random_uuid()::text::bytea),$2,clock_timestamp(),clock_timestamp()+interval '1 day')`, token, user)
		exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES ($1,'fleet-config:export')`, token)
	}
	grant := uuid.New()
	exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1,'grant',sha256(gen_random_uuid()::text::bytea),$2,clock_timestamp(),clock_timestamp()+interval '1 day')`, grant, unmapped)
	exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES ($1,'agent:operations')`, grant)

	fingerprinttest.Apply(ctx, t, h, target)

	state := func(user uuid.UUID) (role *string, sessions, tokens int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT (SELECT role FROM users WHERE id=$1),
			(SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL),
			(SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1 AND revoked_at IS NULL)`, user).Scan(&role, &sessions, &tokens); err != nil {
			t.Fatal(err)
		}
		return
	}
	if role, sessions, live := state(unmapped); role != nil || sessions != 0 || live != 0 {
		t.Fatalf("unmapped SCIM user role=%v live sessions=%d live tokens=%d, want none of each", role, sessions, live)
	}
	for name, user := range map[string]uuid.UUID{"owner": owner, "mapped": mapped, "non-SCIM": plain} {
		if role, sessions, live := state(user); role == nil || sessions != 1 || live != 1 {
			t.Fatalf("%s user role=%v live sessions=%d live tokens=%d, want the role, one session and one token", name, role, sessions, live)
		}
	}
	var revoked, audited, events, outbox int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1 AND revoked_by_scim_credential_id=$2),
		(SELECT count(*) FROM api_token_audit_events WHERE operation='revoke' AND actor_kind='scim-credential' AND actor_scim_credential_id=$2 AND subject_token_id IN (SELECT id FROM api_tokens WHERE created_by_user_id=$1)),
		(SELECT count(*) FROM audit_events WHERE event_type='scim.user.role-changed' AND subject_id=$1 AND NOT data ? 'role'),
		(SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded')`, unmapped, credential).Scan(&revoked, &audited, &events, &outbox); err != nil {
		t.Fatal(err)
	}
	if revoked != 2 || audited != 2 || events != 1 || outbox != 1 {
		t.Fatalf("revoked=%d token audits=%d role-removal events=%d outbox=%d, want 2, 2, 1, 1", revoked, audited, events, outbox)
	}
}

// reconcileFixture is a predecessor database holding an Owner, an OIDC
// connection and any SCIM credentials the case asks for.
type reconcileFixture struct {
	ctx        context.Context
	t          *testing.T
	h          *testdb.Harness
	current    appschema.Source
	index      int
	owner      uuid.UUID
	connection uuid.UUID
}

func newReconcileFixture(t *testing.T) *reconcileFixture {
	t.Helper()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == rolelessUserMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", rolelessUserMigrationID)
	}
	f := &reconcileFixture{ctx: t.Context(), t: t, h: h, current: current, index: index, owner: uuid.New(), connection: uuid.New()}
	fingerprinttest.Apply(f.ctx, t, f.h, fingerprinttest.SnapshotSource(t, current, index))
	f.exec(`INSERT INTO users(id,role,state) VALUES ($1,'owner','active')`, f.owner)
	f.exec(`INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,state,created_at,updated_at) VALUES (true,$1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,sha256('c'),'active',clock_timestamp(),clock_timestamp())`, f.connection)
	return f
}

func (f *reconcileFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
		f.t.Fatalf("%v: %s", err, query)
	}
}

// credential adds a SCIM bearer credential created at the given offset from now.
func (f *reconcileFixture) credential(age string) uuid.UUID {
	id := uuid.New()
	f.exec(`INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at,retired_at) VALUES ($1,sha256(gen_random_uuid()::text::bytea),'retired',clock_timestamp()-$2::interval,clock_timestamp())`, id, age)
	return id
}

// scimUser adds an SCIM-provisioned user in no group, with one session and one token.
func (f *reconcileFixture) scimUser(role, state string, customRole *uuid.UUID) uuid.UUID {
	user, oidcID, scimID := uuid.New(), uuid.New(), uuid.New()
	f.exec(`INSERT INTO users(id,role,state,custom_role_id) VALUES ($1,$2,$3,$4)`, user, role, state, customRole)
	f.exec(`INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) VALUES ($1,$2,'https://issuer.example.test',$3,$4,'active',clock_timestamp())`, oidcID, f.connection, user.String(), user)
	f.exec(`INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,$2,$2,$3,$4,'https://issuer.example.test',$2,true,clock_timestamp(),clock_timestamp())`, scimID, user.String(), user, oidcID)
	f.exec(`INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES ($1,'general',sha256(gen_random_uuid()::text::bytea),sha256(gen_random_uuid()::text::bytea),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, user)
	token := uuid.New()
	f.exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1,'token',sha256(gen_random_uuid()::text::bytea),$2,clock_timestamp(),clock_timestamp()+interval '1 day')`, token, user)
	f.exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES ($1,'fleet-config:export')`, token)
	return user
}

func (f *reconcileFixture) upgrade() {
	f.t.Helper()
	target := f.current
	if f.index+1 < len(f.current.Steps) {
		target = fingerprinttest.SnapshotSource(f.t, f.current, f.index+1)
	}
	fingerprinttest.Apply(f.ctx, f.t, f.h, target)
}

func (f *reconcileFixture) role(user uuid.UUID) (role *string, customRole *uuid.UUID, state string, sessions, tokens int) {
	f.t.Helper()
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT role, custom_role_id, state,
		(SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL),
		(SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1 AND revoked_at IS NULL) FROM users WHERE id=$1`, user).Scan(&role, &customRole, &state, &sessions, &tokens); err != nil {
		f.t.Fatal(err)
	}
	return
}

// The reconcile clears any non-Owner role no group maps, not only the old
// fallback: a custom role and its custom_role_id go together, and the
// users_custom_role_check constraint still holds. A disabled user is cleared
// too and stays disabled.
func TestRolelessUserMigrationReconcilesCustomRoleAndDisabledUsers(t *testing.T) {
	f := newReconcileFixture(t)
	credential := f.credential("1 hour")
	roleID := uuid.New()
	f.exec(`INSERT INTO custom_roles(id,name,name_fold,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES ($1,'Helpdesk','helpdesk',1,$2,clock_timestamp(),$2,clock_timestamp())`, roleID, f.owner)
	custom := f.scimUser("custom", "active", &roleID)
	disabled := f.scimUser("auditor", "disabled", nil)
	f.upgrade()
	if role, customRole, _, sessions, tokens := f.role(custom); role != nil || customRole != nil || sessions != 0 || tokens != 0 {
		t.Fatalf("custom-role SCIM user role=%v custom role=%v sessions=%d tokens=%d, want none of each", role, customRole, sessions, tokens)
	}
	if role, _, state, sessions, tokens := f.role(disabled); role != nil || state != "disabled" || sessions != 0 || tokens != 0 {
		t.Fatalf("disabled SCIM user role=%v state=%q sessions=%d tokens=%d, want no role, still disabled, nothing live", role, state, sessions, tokens)
	}
	var revokedBy uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT revoked_by_scim_credential_id FROM api_tokens WHERE created_by_user_id=$1`, custom).Scan(&revokedBy); err != nil || revokedBy != credential {
		t.Fatalf("revoker = %v, %v; want %v", revokedBy, err, credential)
	}
}

// With no SCIM credential there is nothing to attribute a revocation to, so the
// reconcile leaves everything as it was rather than half-applying.
func TestRolelessUserMigrationDoesNothingWithoutAScimCredential(t *testing.T) {
	f := newReconcileFixture(t)
	user := f.scimUser("auditor", "active", nil)
	f.upgrade()
	if role, _, _, sessions, tokens := f.role(user); role == nil || *role != "auditor" || sessions != 1 || tokens != 1 {
		t.Fatalf("user without a credential present role=%v sessions=%d tokens=%d, want it untouched", role, sessions, tokens)
	}
	var events int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='scim.user.role-changed'`).Scan(&events); err != nil || events != 0 {
		t.Fatalf("role-change events = %d, %v; want 0", events, err)
	}
}

// With several credentials the revocations and the audit event name the latest.
func TestRolelessUserMigrationAttributesToTheLatestCredential(t *testing.T) {
	f := newReconcileFixture(t)
	f.credential("3 hours")
	latest := f.credential("1 minute")
	f.credential("2 hours")
	user := f.scimUser("operator", "active", nil)
	f.upgrade()
	var revokedBy, auditedBy uuid.UUID
	var eventCredential string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT
		(SELECT revoked_by_scim_credential_id FROM api_tokens WHERE created_by_user_id=$1),
		(SELECT actor_scim_credential_id FROM api_token_audit_events WHERE operation='revoke' AND subject_token_id IN (SELECT id FROM api_tokens WHERE created_by_user_id=$1)),
		(SELECT data->>'scimCredentialId' FROM audit_events WHERE event_type='scim.user.role-changed' AND subject_id=$1)`, user).Scan(&revokedBy, &auditedBy, &eventCredential); err != nil {
		t.Fatal(err)
	}
	if revokedBy != latest || auditedBy != latest || eventCredential != latest.String() {
		t.Fatalf("attribution revoked=%v audited=%v event=%s, want the latest credential %v", revokedBy, auditedBy, eventCredential, latest)
	}
}
