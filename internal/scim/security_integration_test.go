package scim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestDeprovisioningMakesAnActualAuthenticationAttemptFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, user, identity := seedSCIMIdentity(ctx, t, harness)
	token := bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := domainDigest("brewmdm.session-token/v1", token)
	csrfDigest := domainDigest("brewmdm.session-csrf/v1", csrf)
	now := time.Now().UTC()
	var sessionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO sessions (user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,'general',$2,$3,$4,$4,$4,$5,$6) RETURNING id`, user, tokenDigest[:], csrfDigest[:], now, now.Add(time.Hour), now.Add(2*time.Hour)).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	signInSCIMSession(ctx, t, harness, sessionID.String())
	store := auth.NewStore(harness.ApplicationPool())
	if _, err := store.AuthorizeSession(ctx, token, csrf, auth.GeneralSession); err != nil {
		t.Fatalf("precondition authentication failed: %v", err)
	}
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DeactivateUser(ctx, Actor{CredentialID: actor.String()}, identity.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthorizeSession(ctx, token, csrf, auth.GeneralSession); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("authentication after deactivation error=%v, want unavailable", err)
	}
	if err := service.DeactivateUser(ctx, Actor{CredentialID: actor.String()}, identity.String()); err != nil {
		t.Fatalf("idempotent deactivation: %v", err)
	}
	var users, oidc, sessions, changedAudits, noOpAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE id=$1 AND state='disabled'),(SELECT count(*) FROM oidc_identities WHERE user_id=$1 AND state='disabled'),(SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NOT NULL),(SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='user.deactivate' AND actor_kind='scim-credential' AND actor_id=$2 AND outcome='changed'),(SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='user.deactivate' AND actor_kind='scim-credential' AND actor_id=$2 AND outcome='no-op')`, user, actor).Scan(&users, &oidc, &sessions, &changedAudits, &noOpAudits); err != nil || users != 1 || oidc != 1 || sessions != 1 || changedAudits != 1 || noOpAudits != 1 {
		t.Fatalf("disabled users=%d oidc=%d sessions=%d changedAudits=%d noOpAudits=%d err=%v", users, oidc, sessions, changedAudits, noOpAudits, err)
	}
}

func TestDeprovisioningUsesIdentityBeforeUserLockOrder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, scimIdentityID := seedSCIMIdentity(ctx, t, harness)
	var oidcIdentityID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT oidc_identity_id FROM scim_identities WHERE id=$1`, scimIdentityID).Scan(&oidcIdentityID); err != nil {
		t.Fatalf("read SCIM OIDC identity: %v", err)
	}

	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin lock-order witness: %v", err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, `SELECT id FROM oidc_identities WHERE id=$1 FOR UPDATE`, oidcIdentityID); err != nil {
		t.Fatalf("lock OIDC identity first: %v", err)
	}

	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- service.DeactivateUser(ctx, Actor{CredentialID: actor.String()}, scimIdentityID.String())
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT count(*)
FROM pg_stat_activity
WHERE datname=current_database()
  AND pid <> pg_backend_pid()
  AND wait_event_type='Lock'
  AND query ~ 'oidc_identities'`).Scan(&waiting); err != nil {
			t.Fatalf("observe identity lock waiter: %v", err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SCIM deactivation never waited behind the identity lock")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := blocker.Exec(ctx, `SET LOCAL lock_timeout='750ms'`); err != nil {
		t.Fatalf("set lock-order witness timeout: %v", err)
	}
	if _, err := blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, userID); err != nil {
		t.Fatalf("identity-first transaction could not acquire user lock: %v", err)
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatalf("release lock-order witness: %v", err)
	}

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("deactivate after identity lock release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SCIM deactivation did not complete after identity lock release")
	}
	var disabledUsers, disabledIdentities int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
  (SELECT count(*) FROM users WHERE id=$1 AND state='disabled'),
  (SELECT count(*) FROM oidc_identities WHERE id=$2 AND state='disabled')`, userID, oidcIdentityID).Scan(&disabledUsers, &disabledIdentities); err != nil {
		t.Fatalf("read deprovisioned authority: %v", err)
	}
	if disabledUsers != 1 || disabledIdentities != 1 {
		t.Fatalf("disabled users=%d identities=%d, want 1/1", disabledUsers, disabledIdentities)
	}
}

func TestOwnerMappingIsStructurallyUnrepresentable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, _, _ := seedSCIMIdentity(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_group_role_mappings (external_group_id,role,configured_by_user_id,created_at,updated_at) VALUES ('owners','owner',$1,clock_timestamp(),clock_timestamp())`, actor); err == nil {
		t.Fatal("database represented a SCIM owner grant")
	}
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
	if err := service.SetGroupMapping(ctx, owner, "owners", GroupMappingChoice{Role: "owner"}, "invalid"); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("SetGroupMapping(owner) error=%v, want invalid role", err)
	}
}

func TestBearerRotationAndGroupMappingRequireFreshOwnerOrAdminSession(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := scimHarness(t)
	pool := harness.ApplicationPool()
	actor, member, identity := seedSCIMIdentity(ctx, t, harness)
	owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
	adminID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, adminID); err != nil {
		t.Fatal(err)
	}
	admin := seedSCIMOwnerSession(ctx, t, harness, adminID, true)
	unsigned := seedSCIMOwnerSession(ctx, t, harness, actor, false)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := service.RotateBearer(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	provisioner, ok := service.VerifyBearer(ctx, bearer)
	if !ok {
		t.Fatal("fresh Owner's bearer could not authenticate")
	}
	const group = "freshness-fixture"
	if err := setFleetMapping(ctx, service, owner, group, RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(ctx, provisioner, Group{ID: group, DisplayName: "Fixture", Members: []string{identity.String()}}); err != nil {
		t.Fatal(err)
	}
	if err := setFleetMapping(ctx, service, owner, group, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	type state struct {
		credentials, audits int
		mapping, memberRole ProvisionedRole
	}
	readState := func(t *testing.T) state {
		t.Helper()
		var stored state
		if err := pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM scim_bearer_credentials),
			(SELECT count(*) FROM scim_provisioning_audit_events),
			(SELECT role FROM scim_group_role_mappings WHERE external_group_id=$1),
			(SELECT role FROM access_assignments WHERE user_id=$2)`, group, member).Scan(&stored.credentials, &stored.audits, &stored.mapping, &stored.memberRole); err != nil {
			t.Fatal(err)
		}
		return stored
	}
	if got := readState(t); got.mapping != RoleAdmin || got.memberRole != RoleAdmin {
		t.Fatalf("fresh Owner's mapping did not change member role: %+v", got)
	}
	if err := setFleetMapping(ctx, service, admin, group, RoleAuditor); err != nil {
		t.Fatal(err)
	}
	if got := readState(t); got.mapping != RoleAuditor || got.memberRole != RoleAuditor {
		t.Fatalf("Admin did not remove mapped Admin: %+v", got)
	}
	if err := setFleetMapping(ctx, service, admin, group, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if got := readState(t); got.mapping != RoleAdmin || got.memberRole != RoleAdmin {
		t.Fatalf("Admin did not grant mapped Admin: %+v", got)
	}
	prior := bearer
	bearer, err = service.RotateBearer(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := service.VerifyBearer(ctx, prior); ok {
		t.Fatal("Admin rotation left previous credential active")
	}
	if provisioner, ok = service.VerifyBearer(ctx, bearer); !ok {
		t.Fatal("fresh Admin's bearer could not authenticate")
	}
	for _, tc := range []struct {
		name, change string
		session      auth.Session
	}{
		{"stale Owner", `fresh_at=clock_timestamp()-interval '2 hours'`, owner},
		{"stale Admin", `fresh_at=clock_timestamp()-interval '2 hours'`, admin},
		{"Owner with no provider identity", "", unsigned},
		{"expired Owner", `fresh_at=clock_timestamp(),idle_expires_at=clock_timestamp()-interval '1 second'`, owner},
		// The previously accepted session is revoked before the write begins.
		{"revoked Owner", `idle_expires_at=absolute_expires_at,revoked_at=clock_timestamp()`, owner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.change != "" {
				if _, err := pool.Exec(ctx, `UPDATE sessions SET `+tc.change+` WHERE id=$1`, tc.session.ID); err != nil {
					t.Fatal(err)
				}
			}
			before := readState(t)
			if token, err := service.RotateBearer(ctx, tc.session); !errors.Is(err, ErrForbidden) || token != "" {
				t.Errorf("rotation returned a bearer=%t, error=%v, want forbidden with no bearer", token != "", err)
			}
			if err := setFleetMapping(ctx, service, tc.session, group, RoleAuditor); !errors.Is(err, ErrForbidden) {
				t.Errorf("mapping error=%v, want forbidden", err)
			}
			if after := readState(t); before != after {
				t.Errorf("denial changed persisted SCIM state: before=%+v after=%+v", before, after)
			}
			if got, ok := service.VerifyBearer(ctx, bearer); !ok || got != provisioner {
				t.Error("denial changed the active credential")
			}
		})
	}
}

// Under OIDC session authority (#1668) an elevated OIDC Owner rotates the
// provisioning bearer and maps groups; an aged one is asked to step up and a
// session with no provider identity is refused, with no change.
func TestBearerRotationAndGroupMappingUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	background := t.Context()
	harness := scimHarness(t)
	pool := harness.ApplicationPool()
	actor, member, identity := seedSCIMIdentity(background, t, harness)
	owner := seedSCIMOwnerSession(background, t, harness, actor, false)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const group = "oidc-authority"
	refused := func(name string, prompt bool) {
		t.Helper()
		for step, run := range map[string]func(context.Context) error{
			"rotation": func(ctx context.Context) error { _, err := service.RotateBearer(ctx, owner); return err },
			"mapping":  func(ctx context.Context) error { return setFleetMapping(ctx, service, owner, group, RoleAuditor) },
		} {
			ctx := auth.WithStepUpSignal(background)
			if err := run(ctx); !errors.Is(err, ErrForbidden) || auth.StepUpRequired(ctx) != prompt {
				t.Errorf("%s %s = %v marked=%t, want forbidden prompt=%t", name, step, err, auth.StepUpRequired(ctx), prompt)
			}
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(background, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	refused("Owner with no identity", false)
	signInSCIMSession(background, t, harness, owner.ID)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE user_id=$1`, actor)
	refused("aged OIDC Owner", true)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, actor)
	bearer, err := service.RotateBearer(background, owner)
	if err != nil {
		t.Fatal(err)
	}
	provisioner, ok := service.VerifyBearer(background, bearer)
	if !ok {
		t.Fatal("the elevated Owner's bearer could not authenticate")
	}
	if err := setFleetMapping(background, service, owner, group, RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(background, provisioner, Group{ID: group, DisplayName: "OIDC", Members: []string{identity.String()}}); err != nil {
		t.Fatal(err)
	}
	if err := setFleetMapping(background, service, owner, group, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	var role string
	if err := pool.QueryRow(background, `SELECT role FROM access_assignments WHERE user_id=$1`, member).Scan(&role); err != nil || role != "admin" {
		t.Fatalf("mapped member role = %q, %v", role, err)
	}
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, actor)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE user_id=$1`, actor)
	refused("aged OIDC Admin", true)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, actor)
	exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, actor)
	refused("OIDC Operator", false)
}

func TestSCIMMappingPreservesMappingTokenAndUserLockOrder(t *testing.T) {
	t.Parallel()
	harness := scimHarness(t)
	ctx := t.Context()
	pool := harness.ApplicationPool()
	actor, member, identity := seedSCIMIdentity(ctx, t, harness)
	owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const group = "lock-order"
	if err := setFleetMapping(ctx, service, owner, group, RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(ctx, Actor{CredentialID: actor.String()}, Group{ID: group, DisplayName: "Fixture", Members: []string{identity.String()}}); err != nil {
		t.Fatal(err)
	}
	tokenID := uuid.New()
	digest := sha256.Sum256([]byte(t.Name()))
	if _, err := pool.Exec(ctx, `INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1,'fixture',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, tokenID, digest[:], member); err != nil {
		t.Fatal(err)
	}
	const lockMinterRowSQL = `SELECT id FROM api_tokens WHERE id=$1 FOR UPDATE`
	for _, tc := range []struct {
		name, first, second string
		firstArg, secondArg any
	}{
		{"mapping before tokens", `SELECT external_group_id FROM scim_group_role_mappings WHERE external_group_id=$1 FOR UPDATE`, lockMinterRowSQL, group, tokenID},
		{"tokens before actor", lockMinterRowSQL, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, tokenID, actor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			witness, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = witness.Rollback(t.Context()) }()
			if _, err := witness.Exec(ctx, tc.first, tc.firstArg); err != nil {
				t.Fatal(err)
			}
			pid := witness.Conn().PgConn().PID()
			done := make(chan error, 1)
			go func() { done <- setFleetMapping(ctx, service, owner, group, RoleOperator) }()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				var waiting bool
				if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("mapping returned before waiting on the witness: %v", err)
				case <-tick.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			if _, err := witness.Exec(ctx, tc.second+` NOWAIT`, tc.secondArg); err != nil {
				t.Errorf("the waiting mapping already held the later lock: %v", err)
			}
			if err := witness.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func seedSCIMOwnerSession(ctx context.Context, t *testing.T, harness *testdb.Harness, userID uuid.UUID, signedIn bool) auth.Session {
	t.Helper()
	sessionID := uuid.New()
	pool := harness.ApplicationPool()
	token, csrf := sha256.Sum256([]byte("scim-session:"+sessionID.String())), sha256.Sum256([]byte("scim-csrf:"+sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) SELECT $1,$2,'general',$3,$4,now,now,now+interval '1 hour',now+interval '2 hours' FROM (SELECT clock_timestamp() AS now) clock`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	if signedIn {
		signInSCIMSession(ctx, t, harness, sessionID.String())
	}
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession}
}

// signInSCIMSession binds the fixture's connection, which seedOIDCIdentityOnly
// leaves unbound, and signs the session in on it.
func signInSCIMSession(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID string) {
	t.Helper()
	bindSCIMConnection(ctx, t, harness)
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
}

// bindSCIMConnection gives the fixture's connection the startup binding that a
// session on it needs to hold any authority.
func bindSCIMConnection(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE oidc_connections SET trust_digest = config_digest WHERE state = 'active' AND trust_digest IS NULL`); err != nil {
		t.Fatal(err)
	}
}

func TestBearerRotationPersistsOnlyDigestAndImmediatelyRetiresPriorCredential(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, _, _ := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	service.random = bytes.NewReader(append(bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32)...))
	owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
	first, err := service.RotateBearer(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.RotateBearer(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("rotation returned the same bearer")
	}
	if _, ok := service.VerifyBearer(ctx, first); ok {
		t.Fatal("retired bearer still authenticates")
	}
	if _, ok := service.VerifyBearer(ctx, second); !ok {
		t.Fatal("new bearer does not authenticate")
	}
	var plaintext, active, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE encode(token_digest,'escape') IN ($1,$2)),count(*) FILTER (WHERE state='active'),(SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='credential.rotate') FROM scim_bearer_credentials`, first, second).Scan(&plaintext, &active, &audits); err != nil {
		t.Fatal(err)
	}
	if plaintext != 0 || active != 1 || audits != 2 {
		t.Fatalf("plaintext=%d active=%d audits=%d", plaintext, active, audits)
	}
}

func TestLocalGroupMappingIsTheSoleRoleAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
	if err := setFleetMapping(ctx, service, owner, "managed-admins", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(ctx, Actor{CredentialID: actor.String()}, Group{ID: "managed-admins", DisplayName: "Managed administrators", Members: []string{identity.String()}}); err != nil {
		t.Fatal(err)
	}
	var role string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT role FROM access_assignments WHERE user_id=$1`, user).Scan(&role); err != nil || role != "admin" {
		t.Fatalf("role=%q err=%v", role, err)
	}
	if err := setFleetMapping(ctx, service, owner, "managed-admins", RoleAuditor); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT role FROM access_assignments WHERE user_id=$1`, user).Scan(&role); err != nil || role != "auditor" {
		t.Fatalf("remapped role=%q err=%v", role, err)
	}
	var audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM scim_provisioning_audit_events WHERE operation IN ('mapping.set','group.replace')`).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("audits=%d err=%v", audits, err)
	}
}

func TestUserProvisioningCorrelatesExistingOIDCIdentityWithoutDuplicationAndAuditsReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, oidcID := seedOIDCIdentityOnly(ctx, t, harness, "operator", "correlated-subject")
	seedActiveCredential(ctx, t, harness, actor)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	name := "Ada Example"
	first, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "correlated-subject", UserName: "person@example.test", DisplayName: &name, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "correlated-subject", UserName: "person@example.test", DisplayName: &name, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Fatalf("replay changed SCIM identity: first=%s second=%s", first.ID, second.ID)
	}
	var persistedName, source string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name, display_name_source FROM users WHERE id=$1`, userID).Scan(&persistedName, &source); err != nil || persistedName != name || source != "scim" {
		t.Fatalf("persisted SCIM name=%q source=%q err=%v", persistedName, source, err)
	}
	filtered, err := service.ListUsers(ctx, "person@example.test", false)
	if err != nil || len(filtered) != 1 || filtered[0].ID != first.ID {
		t.Fatalf("filtered users=%#v err=%v", filtered, err)
	}
	byExternalID, err := service.ListUsers(ctx, "correlated-subject", false)
	if err != nil || len(byExternalID) != 0 {
		t.Fatalf("userName filter matched externalId: users=%#v err=%v", byExternalID, err)
	}
	got, err := service.GetUser(ctx, first.ID)
	if err != nil || !reflect.DeepEqual(got, first) {
		t.Fatalf("GetUser=%#v err=%v want=%#v", got, err, first)
	}
	var users, oidcIdentities, scimIdentities int
	var linkedUser, linkedOIDC uuid.UUID
	var issuer, subject string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM oidc_identities),(SELECT count(*) FROM scim_identities),(SELECT user_id FROM scim_identities WHERE id=$1),(SELECT oidc_identity_id FROM scim_identities WHERE id=$1),(SELECT oidc_issuer FROM scim_identities WHERE id=$1),(SELECT oidc_subject FROM scim_identities WHERE id=$1)`, first.ID).Scan(&users, &oidcIdentities, &scimIdentities, &linkedUser, &linkedOIDC, &issuer, &subject); err != nil {
		t.Fatal(err)
	}
	if users != 2 || oidcIdentities != 1 || scimIdentities != 1 || linkedUser != userID || linkedOIDC != oidcID || issuer != "https://issuer.example.test" || subject != "correlated-subject" {
		t.Fatalf("users=%d oidc=%d scim=%d linkedUser=%s linkedOIDC=%s correlation=%s/%s", users, oidcIdentities, scimIdentities, linkedUser, linkedOIDC, issuer, subject)
	}
	var role *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1) FROM users WHERE id=$1`, userID).Scan(&role); err != nil || role != nil {
		t.Fatalf("unmapped correlated user role=%v err=%v, want no console role", role, err)
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT actor_kind,actor_id,operation,outcome FROM scim_provisioning_audit_events WHERE operation='user.upsert' ORDER BY occurred_at,id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	wantOutcomes := []string{"changed", "no-op"}
	index := 0
	for rows.Next() {
		var actorKind, actorID, operation, outcome string
		if err := rows.Scan(&actorKind, &actorID, &operation, &outcome); err != nil {
			t.Fatal(err)
		}
		if index >= len(wantOutcomes) || actorKind != "scim-credential" || actorID != actor.String() || operation != "user.upsert" || outcome != wantOutcomes[index] {
			t.Fatalf("audit[%d]=%s/%s/%s/%s", index, actorKind, actorID, operation, outcome)
		}
		index++
	}
	if index != len(wantOutcomes) || rows.Err() != nil {
		t.Fatalf("audit rows=%d err=%v", index, rows.Err())
	}
}

func TestOwnerOIDCIdentityIsOutsideSCIMLifecycleAndRefusalIsAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, _, _ := seedOIDCIdentityOnly(ctx, t, harness, "owner", "last-owner-subject")
	seedActiveCredential(ctx, t, harness, actor)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "last-owner-subject", UserName: "owner@example.test", Active: true}); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("UpsertUser(owner) error=%v, want owner protection", err)
	}
	var identities, refusals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM scim_identities),(SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='user.upsert' AND outcome='refused' AND actor_kind='scim-credential' AND actor_id=$1)`, actor).Scan(&identities, &refusals); err != nil {
		t.Fatal(err)
	}
	if identities != 0 || refusals != 1 {
		t.Fatalf("SCIM identities=%d refusal audits=%d", identities, refusals)
	}
}

func TestGroupOperationsAndFilteringArePersistedAndAuditedWithExternalActor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
	if err := setFleetMapping(ctx, service, owner, "managed-operators", RoleOperator); err != nil {
		t.Fatal(err)
	}
	created, err := service.ReplaceGroup(ctx, Actor{CredentialID: actor.String()}, Group{ID: "managed-operators", DisplayName: "Managed operators", Members: []string{identity.String()}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.GetGroup(ctx, created.ID)
	if err != nil || got.ID != created.ID || len(got.Members) != 1 || got.Members[0] != identity.String() {
		t.Fatalf("GetGroup=%#v err=%v", got, err)
	}
	filtered, err := service.ListGroups(ctx, "Managed operators", false)
	if err != nil || len(filtered) != 1 || filtered[0].ID != created.ID {
		t.Fatalf("filtered groups=%#v err=%v", filtered, err)
	}
	if err := service.DeleteGroup(ctx, Actor{CredentialID: actor.String()}, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetGroup(ctx, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetGroup(deleted) error=%v, want not found", err)
	}
	var role *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1) FROM users WHERE id=$1`, user).Scan(&role); err != nil || role != nil {
		t.Fatalf("role after group deletion=%v err=%v, want no console role", role, err)
	}
	var mapped, replaced, deleted int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE operation='mapping.set' AND actor_kind='browser-user' AND actor_id=$1),count(*) FILTER (WHERE operation='group.replace' AND actor_kind='scim-credential' AND actor_id=$1),count(*) FILTER (WHERE operation='group.delete' AND actor_kind='scim-credential' AND actor_id=$1) FROM scim_provisioning_audit_events`, actor).Scan(&mapped, &replaced, &deleted); err != nil {
		t.Fatal(err)
	}
	if mapped != 1 || replaced != 1 || deleted != 1 {
		t.Fatalf("mapping audits=%d replace audits=%d delete audits=%d", mapped, replaced, deleted)
	}
}

// scimHarness applies the whole current schema: the SCIM service writes typed
// rows to audit_events, whose constraints are restated by later fragments.
var scimSchema = sync.OnceValues(dbschema.Source)

func scimHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := scimSchema()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedSCIMIdentity(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	actor, user, oidcIdentity := seedOIDCIdentityOnly(ctx, t, harness, "operator", "external-user")
	scimIdentity := uuid.New()
	now := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,'external-user','user@example.test',$2,$3,'https://issuer.example.test','external-user',true,$4,$4)`, scimIdentity, user, oidcIdentity, now); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("discovery"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,$2,'active',$3)`, actor, digest[:], now); err != nil {
		t.Fatal(err)
	}
	return actor, user, scimIdentity
}

func seedOIDCIdentityOnly(ctx context.Context, t *testing.T, harness *testdb.Harness, role, subject string) (uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	actor, user, connection, oidcIdentity := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	if role == "owner" {
		user = actor
		if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,created_at) VALUES($1,$2) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user, now); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := harness.ApplicationPool().Exec(ctx, `WITH people AS (INSERT INTO users(id,created_at) VALUES($1,$3),($2,$3) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE WHEN id=$1 THEN 'owner' ELSE $4 END,false FROM people`, actor, user, now, role); err != nil {
			t.Fatal(err)
		}
	}
	digest := sha256.Sum256([]byte("discovery"))
	configDigest := sha256.Sum256([]byte("config"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,state,created_at,updated_at) VALUES (true,$1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',$2,'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,$3,'active',$4,$4)`, connection, digest[:], configDigest[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) VALUES ($1,$2,'https://issuer.example.test',$3,$4,'active',$5)`, oidcIdentity, connection, subject, user, now); err != nil {
		t.Fatal(err)
	}
	return actor, user, oidcIdentity
}

// seedActiveCredential gives a SCIM actor the active credential row of the
// active connection that every SCIM write re-reads (#1667).
func seedActiveCredential(ctx context.Context, t *testing.T, harness *testdb.Harness, credential uuid.UUID) {
	t.Helper()
	digest := sha256.Sum256(credential[:])
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES($1,$2,'active',clock_timestamp())`, credential, digest[:]); err != nil {
		t.Fatal(err)
	}
}

func domainDigest(domain string, value []byte) [32]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}

// TestUpsertAndDeactivateShareOneLockOrder interleaves a reactivating upsert
// with a deactivation of the same identity. A witness holds the SCIM identity
// row while the deactivation queues on it first and the upsert second. Were
// the upsert to lock the OIDC identity and user before the SCIM identity, the
// released deactivation would hold the SCIM row and wait for the OIDC row the
// upsert holds, and Postgres would abort one side with 40P01.
func TestUpsertAndDeactivateShareOneLockOrder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, userID, scimIdentityID := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}

	witness, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin lock-order witness: %v", err)
	}
	defer func() { _ = witness.Rollback(ctx) }()
	if _, err := witness.Exec(ctx, `SELECT id FROM scim_identities WHERE id=$1 FOR UPDATE`, scimIdentityID); err != nil {
		t.Fatalf("witness lock SCIM identity: %v", err)
	}

	deactivated := make(chan error, 1)
	go func() {
		deactivated <- service.DeactivateUser(ctx, Actor{CredentialID: actor.String()}, scimIdentityID.String())
	}()
	waitForSCIMLockWaiters(ctx, t, harness, 1)
	upserted := make(chan error, 1)
	go func() {
		_, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "external-user", UserName: "user@example.test", Active: true})
		upserted <- err
	}()
	waitForSCIMLockWaiters(ctx, t, harness, 2)
	if err := witness.Rollback(ctx); err != nil {
		t.Fatalf("release lock-order witness: %v", err)
	}

	for name, result := range map[string]chan error{"deactivate": deactivated, "upsert": upserted} {
		select {
		case err := <-result:
			if err != nil {
				t.Errorf("%s after witness release: %v (a deadlock abort surfaces as unavailable)", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not complete after witness release", name)
		}
	}
	var userActive, scimActive bool
	var deactivations, upserts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
  (SELECT state='active' FROM users WHERE id=$1),
  (SELECT active FROM scim_identities WHERE id=$2),
  (SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='user.deactivate' AND actor_id=$3),
  (SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='user.upsert' AND actor_id=$3)`, userID, scimIdentityID, actor).Scan(&userActive, &scimActive, &deactivations, &upserts); err != nil {
		t.Fatalf("read lifecycle outcome: %v", err)
	}
	if userActive != scimActive || deactivations != 1 || upserts != 1 {
		t.Fatalf("user active=%t SCIM active=%t deactivations=%d upserts=%d, want agreeing state and one audit each", userActive, scimActive, deactivations, upserts)
	}
}

// TestConcurrentFirstProvisioningConverges holds the first upsert at the OIDC
// identity until the second queues on its roster lease. Only the first sees a
// missing SCIM row; both must return the identity that it creates.
func TestConcurrentFirstProvisioningConverges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, _, oidcIdentityID := seedOIDCIdentityOnly(ctx, t, harness, "operator", "first-subject")
	digest := sha256.Sum256([]byte("first-provisioning"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,$2,'active',$3)`, actor, digest[:], time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	witness, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin provisioning witness: %v", err)
	}
	defer func() { _ = witness.Rollback(ctx) }()
	if _, err := witness.Exec(ctx, `SELECT id FROM oidc_identities WHERE id=$1 FOR UPDATE`, oidcIdentityID); err != nil {
		t.Fatalf("witness lock OIDC identity: %v", err)
	}
	type result struct {
		id  string
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			saved, err := service.UpsertUser(ctx, Actor{CredentialID: actor.String()}, User{ExternalID: "first-subject", UserName: "first@example.test", Active: true})
			results <- result{saved.ID, err}
		}()
	}
	// Require both edges of the blocking chain, not just two busy backends.
	waitForBlockedBackends(ctx, t, harness, "OIDC identity then roster lease", 2, `
SELECT count(DISTINCT waiter.pid)
FROM pg_stat_activity first_upsert
JOIN pg_stat_activity second_upsert ON first_upsert.pid=ANY(pg_blocking_pids(second_upsert.pid))
CROSS JOIN LATERAL (VALUES (first_upsert.pid), (second_upsert.pid)) AS waiter(pid)
WHERE first_upsert.datname=current_database() AND second_upsert.datname=current_database()
  AND first_upsert.wait_event_type='Lock' AND second_upsert.wait_event_type='Lock'
  AND first_upsert.query ~ 'oidc_identities' AND $1=ANY(pg_blocking_pids(first_upsert.pid))
  AND second_upsert.query ~ 'group_protected_target_lease'`, witness.Conn().PgConn().PID())
	if err := witness.Rollback(ctx); err != nil {
		t.Fatalf("release provisioning witness: %v", err)
	}
	var ids [2]string
	for i := range ids {
		select {
		case got := <-results:
			if got.err != nil {
				t.Errorf("concurrent first provisioning: %v", got.err)
			}
			ids[i] = got.id
		case <-time.After(10 * time.Second):
			t.Fatal("concurrent first provisioning did not complete")
		}
	}
	var identities int
	var persisted string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) OVER (), id::text FROM scim_identities WHERE external_id='first-subject'`).Scan(&identities, &persisted); err != nil || identities != 1 {
		t.Fatalf("SCIM identities=%d err=%v, want exactly one", identities, err)
	}
	if ids[0] != persisted || ids[1] != persisted {
		t.Fatalf("upserts returned %v, want both to return %s", ids, persisted)
	}
}

func waitForSCIMLockWaiters(ctx context.Context, t *testing.T, harness *testdb.Harness, want int) {
	t.Helper()
	waitForLockWaiters(ctx, t, harness, "scim_identities", want)
}

// waitForLockWaiters polls pg_stat_activity until want backends wait on a
// heavyweight lock in a statement naming table, or on the Owner invariant
// advisory lock held by another mutation.
func waitForLockWaiters(ctx context.Context, t *testing.T, harness *testdb.Harness, table string, want int) {
	t.Helper()
	waitForBlockedBackends(ctx, t, harness, table, want, `
SELECT count(*)
FROM pg_stat_activity
WHERE datname=current_database()
  AND pid <> pg_backend_pid()
  AND wait_event_type='Lock'
  AND query ~ $1`, table+`|pg_advisory_xact_lock`)
}

func waitForBlockedBackends(ctx context.Context, t *testing.T, harness *testdb.Harness, locks string, want int, query string, arg any) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting int
		if err := harness.ApplicationPool().QueryRow(ctx, query, arg).Scan(&waiting); err != nil {
			t.Fatalf("observe %s lock waiters: %v", locks, err)
		}
		if waiting >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d backends waiting on %s, want %d", waiting, locks, want)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

type primaryAuditRow struct {
	ID      uuid.UUID
	Type    string
	Actor   *uuid.UUID
	Device  *uuid.UUID
	Subject *uuid.UUID
	Data    map[string]any
}

// newPrimaryAuditRows returns the SCIM and role-change rows of audit_events not
// in seen, sorted by type then data, and marks them seen.
func newPrimaryAuditRows(ctx context.Context, t *testing.T, harness *testdb.Harness, seen map[uuid.UUID]bool) []primaryAuditRow {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT id,event_type,actor_user_id,actor_device_id,subject_id,data FROM audit_events WHERE event_type LIKE 'scim.%' OR event_type IN ('user.role.changed','user.disabled','user.reinstated')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var fresh []primaryAuditRow
	for rows.Next() {
		var row primaryAuditRow
		var raw []byte
		if err := rows.Scan(&row.ID, &row.Type, &row.Actor, &row.Device, &row.Subject, &raw); err != nil {
			t.Fatal(err)
		}
		if seen[row.ID] {
			continue
		}
		if err := json.Unmarshal(raw, &row.Data); err != nil {
			t.Fatal(err)
		}
		seen[row.ID] = true
		fresh = append(fresh, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].Type < fresh[j].Type })
	return fresh
}

func requireUUID(t *testing.T, label string, got *uuid.UUID, want uuid.UUID) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("%s=%v, want %s", label, got, want)
	}
}

func requireNoUUID(t *testing.T, label string, got *uuid.UUID) {
	t.Helper()
	if got != nil {
		t.Fatalf("%s=%s, want NULL", label, got)
	}
}

func TestSCIMPrivilegeChangesReachThePrimaryAuditTrail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	owner, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	session := seedSCIMOwnerSession(ctx, t, harness, owner, true)
	seen := map[uuid.UUID]bool{}
	step := func(name string, wantTypes ...string) []primaryAuditRow {
		t.Helper()
		rows := newPrimaryAuditRows(ctx, t, harness, seen)
		var got []string
		for _, row := range rows {
			got = append(got, row.Type)
		}
		sort.Strings(wantTypes)
		if !reflect.DeepEqual(got, append([]string(nil), wantTypes...)) && (len(got) != 0 || len(wantTypes) != 0) {
			t.Fatalf("%s wrote audit rows %v, want %v", name, got, wantTypes)
		}
		for _, row := range rows {
			requireNoUUID(t, name+" actor_device_id", row.Device)
		}
		return rows
	}

	// AC3: bearer rotation, Owner as actor, subject the new credential row.
	bearer, err := service.RotateBearer(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	scimActor, ok := service.VerifyBearer(ctx, bearer)
	if !ok {
		t.Fatal("rotated bearer does not authenticate")
	}
	credential := uuid.MustParse(scimActor.CredentialID)
	rows := step("rotation", "scim.credential.rotated")
	requireUUID(t, "rotation actor", rows[0].Actor, owner)
	requireUUID(t, "rotation subject", rows[0].Subject, credential)
	if !reflect.DeepEqual(rows[0].Data, map[string]any{}) {
		t.Fatalf("rotation data=%v, want {}", rows[0].Data)
	}

	// AC3: a changed mapping writes one event, an unchanged repeat none.
	if err := setFleetMapping(ctx, service, session, "managed-admins", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	rows = step("mapping", "scim.group-mapping.set")
	requireUUID(t, "mapping actor", rows[0].Actor, owner)
	requireNoUUID(t, "mapping subject", rows[0].Subject)
	if !reflect.DeepEqual(rows[0].Data, map[string]any{"role": "admin"}) {
		t.Fatalf("mapping data=%v", rows[0].Data)
	}
	if err := setFleetMapping(ctx, service, session, "managed-admins", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	step("repeated mapping")

	// AC1: a role change from a SCIM group replace has the credential, no actor.
	group := Group{ID: "managed-admins", DisplayName: "Managed administrators", Members: []string{identity.String()}}
	if _, err := service.ReplaceGroup(ctx, scimActor, group); err != nil {
		t.Fatal(err)
	}
	rows = step("group replace", "scim.user.role-changed")
	requireNoUUID(t, "role-change actor", rows[0].Actor)
	requireUUID(t, "role-change subject", rows[0].Subject, user)
	if !reflect.DeepEqual(rows[0].Data, map[string]any{"role": "admin", "scimCredentialId": credential.String()}) {
		t.Fatalf("role-change data=%v", rows[0].Data)
	}
	if _, err := service.ReplaceGroup(ctx, scimActor, group); err != nil {
		t.Fatal(err)
	}
	step("repeated group replace")

	// AC3: a member whose role changes through a remap gets the existing
	// user.role.changed event with the Owner as actor.
	if err := setFleetMapping(ctx, service, session, "managed-admins", RoleOperator); err != nil {
		t.Fatal(err)
	}
	rows = step("remap", "scim.group-mapping.set", "user.role.changed")
	for _, row := range rows {
		requireUUID(t, row.Type+" actor", row.Actor, owner)
		switch row.Type {
		case "user.role.changed":
			requireUUID(t, "remap subject", row.Subject, user)
		case "scim.group-mapping.set":
			if !reflect.DeepEqual(row.Data, map[string]any{"role": "operator"}) {
				t.Fatalf("remap data=%v", row.Data)
			}
		}
	}

	// AC2: deactivation and reactivation each write one event; repeats none.
	if err := service.DeactivateUser(ctx, scimActor, identity.String()); err != nil {
		t.Fatal(err)
	}
	rows = step("deactivation", "scim.user.deactivated")
	requireNoUUID(t, "deactivation actor", rows[0].Actor)
	requireUUID(t, "deactivation subject", rows[0].Subject, user)
	if !reflect.DeepEqual(rows[0].Data, map[string]any{"scimCredentialId": credential.String()}) {
		t.Fatalf("deactivation data=%v", rows[0].Data)
	}
	if err := service.DeactivateUser(ctx, scimActor, identity.String()); err != nil {
		t.Fatal(err)
	}
	step("repeated deactivation")
	input := User{ExternalID: "external-user", UserName: "user@example.test", Active: true}
	if _, err := service.UpsertUser(ctx, scimActor, input); err != nil {
		t.Fatal(err)
	}
	rows = step("reactivation", "scim.user.reactivated")
	requireNoUUID(t, "reactivation actor", rows[0].Actor)
	requireUUID(t, "reactivation subject", rows[0].Subject, user)
	if !reflect.DeepEqual(rows[0].Data, map[string]any{"scimCredentialId": credential.String()}) {
		t.Fatalf("reactivation data=%v", rows[0].Data)
	}
	if _, err := service.UpsertUser(ctx, scimActor, input); err != nil {
		t.Fatal(err)
	}
	step("repeated upsert")
}

type failingAppender struct{}

func (failingAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit store unavailable")
}

// A failed append fails the transaction: the change it describes is not kept.
func TestSCIMPrivilegeChangeIsRolledBackWhenItsAuditAppendFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool(), failingAppender{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DeactivateUser(ctx, Actor{CredentialID: actor.String()}, identity.String()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("DeactivateUser error=%v, want unavailable", err)
	}
	var state string
	var active bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT u.state,s.active FROM users u JOIN scim_identities s ON s.user_id=u.id WHERE u.id=$1`, user).Scan(&state, &active); err != nil || state != "active" || !active {
		t.Fatalf("state=%q active=%v err=%v, want the deactivation rolled back", state, active, err)
	}
}

type rollbackAuditAppender struct {
	appended int
}

func (a *rollbackAuditAppender) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	a.appended++
	// Report a failure after staging the row, without aborting the database
	// transaction ourselves. The service must roll back state and audit together.
	return errors.New("injected primary audit append failure")
}

func TestSCIMWritesRollBackWhenPrimaryAuditAppendFails(t *testing.T) {
	t.Parallel()
	type fixture struct {
		harness        *testdb.Harness
		service        *Service
		owner          auth.Session
		actor          Actor
		user, identity uuid.UUID
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, f fixture, fail func(func(*Service) error))
	}{
		{"rotation", func(t *testing.T, f fixture, fail func(func(*Service) error)) {
			ctx := t.Context()
			bearer, err := f.service.RotateBearer(ctx, f.owner)
			if err != nil {
				t.Fatal(err)
			}
			prior, ok := f.service.VerifyBearer(ctx, bearer)
			if !ok {
				t.Fatal("fixture bearer does not authenticate")
			}
			pool := f.harness.ApplicationPool()
			var before, after int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM scim_bearer_credentials`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			fail(func(service *Service) error {
				replacement, err := service.RotateBearer(ctx, f.owner)
				if replacement != "" {
					t.Error("failed rotation returned a replacement bearer")
				}
				return err
			})
			var stillActive bool
			if err := pool.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(id=$1 AND state='active' AND retired_at IS NULL), false) FROM scim_bearer_credentials`, prior.CredentialID).Scan(&after, &stillActive); err != nil {
				t.Fatal(err)
			}
			if after != before || !stillActive {
				t.Errorf("rotation changed persisted credentials: rows %d -> %d, prior still active=%t", before, after, stillActive)
			}
			if got, ok := f.service.VerifyBearer(ctx, bearer); !ok || got != prior {
				t.Error("prior synthetic bearer no longer authenticates as the same credential")
			}
		}},
		{"mapping", func(t *testing.T, f fixture, fail func(func(*Service) error)) {
			ctx := t.Context()
			const group = "rollback-mapping"
			if err := setFleetMapping(ctx, f.service, f.owner, group, RoleOperator); err != nil {
				t.Fatal(err)
			}
			fail(func(service *Service) error {
				return setFleetMapping(ctx, service, f.owner, group, RoleAuditor)
			})
			var role ProvisionedRole
			if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT role FROM scim_group_role_mappings WHERE external_group_id=$1`, group).Scan(&role); err != nil {
				t.Fatal(err)
			}
			if role != RoleOperator {
				t.Errorf("mapping role=%q after rollback, want operator", role)
			}
		}},
		{"reactivation", func(t *testing.T, f fixture, fail func(func(*Service) error)) {
			ctx := t.Context()
			if err := f.service.DeactivateUser(ctx, f.actor, f.identity.String()); err != nil {
				t.Fatal(err)
			}
			fail(func(service *Service) error {
				_, err := service.UpsertUser(ctx, f.actor, User{ExternalID: "external-user", UserName: "user@example.test", Active: true})
				return err
			})
			var userDisabled, oidcDisabled, scimDisabled bool
			if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT
				u.state='disabled' AND u.disabled_at IS NOT NULL,
				o.state='disabled' AND o.disabled_at IS NOT NULL,
				NOT s.active AND s.deactivated_at IS NOT NULL
			FROM scim_identities s JOIN users u ON u.id=s.user_id
			JOIN oidc_identities o ON o.id=s.oidc_identity_id WHERE s.id=$1`, f.identity).Scan(&userDisabled, &oidcDisabled, &scimDisabled); err != nil {
				t.Fatal(err)
			}
			if !userDisabled || !oidcDisabled || !scimDisabled {
				t.Errorf("disabled state did not survive reactivation failure: user=%t OIDC=%t SCIM=%t", userDisabled, oidcDisabled, scimDisabled)
			}
		}},
		{"role-change", func(t *testing.T, f fixture, fail func(func(*Service) error)) {
			ctx := t.Context()
			group := Group{ID: "rollback-role", DisplayName: "Original", Members: []string{f.identity.String()}}
			if err := setFleetMapping(ctx, f.service, f.owner, group.ID, RoleOperator); err != nil {
				t.Fatal(err)
			}
			if _, err := f.service.ReplaceGroup(ctx, f.actor, group); err != nil {
				t.Fatal(err)
			}
			fail(func(service *Service) error {
				_, err := service.ReplaceGroup(ctx, f.actor, Group{ID: group.ID, DisplayName: "Replacement"})
				return err
			})
			var role ProvisionedRole
			if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT role FROM access_assignments WHERE user_id=$1`, f.user).Scan(&role); err != nil {
				t.Fatal(err)
			}
			if role != RoleOperator {
				t.Errorf("user role=%q after rollback, want operator", role)
			}
			if got, err := f.service.GetGroup(ctx, group.ID); err != nil || !reflect.DeepEqual(got, group) {
				t.Errorf("group changed after role-change failure: got %+v, want %+v, err=%v", got, group, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			harness := scimHarness(t)
			pool := harness.ApplicationPool()
			actor, user, identity := seedSCIMIdentity(ctx, t, harness)
			owner := seedSCIMOwnerSession(ctx, t, harness, actor, true)
			service, err := NewService(pool)
			if err != nil {
				t.Fatal(err)
			}
			readAuditCounts := func() [2]int {
				t.Helper()
				var counts [2]int
				if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events),
					(SELECT count(*) FROM scim_provisioning_audit_events)`).Scan(&counts[0], &counts[1]); err != nil {
					t.Fatal(err)
				}
				return counts
			}
			f := fixture{harness: harness, service: service, owner: owner, actor: Actor{CredentialID: actor.String()}, user: user, identity: identity}
			tc.run(t, f, func(mutate func(*Service) error) {
				before := readAuditCounts()
				appender := &rollbackAuditAppender{}
				faulted, err := NewService(pool, appender)
				if err != nil {
					t.Fatal(err)
				}
				if err := mutate(faulted); !errors.Is(err, ErrUnavailable) {
					t.Errorf("mutation error=%v, want unavailable", err)
				}
				if appender.appended != 1 {
					t.Errorf("staged primary audit rows before failure=%d, want 1", appender.appended)
				}
				if after := readAuditCounts(); after != before {
					t.Errorf("primary and provisioning audit counts changed from %v to %v", before, after)
				}
			})
		})
	}
}

// An Owner can reinstate a SCIM-deactivated account without touching the SCIM
// identity, so a later deactivation must still be audited; only an unchanged
// retry is silent.
func TestSCIMDeactivationIsAuditedAgainAfterAnOwnerReinstates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	scimActor := Actor{CredentialID: actor.String()}
	seen := map[uuid.UUID]bool{}
	deactivations := func() []primaryAuditRow {
		var out []primaryAuditRow
		for _, row := range newPrimaryAuditRows(ctx, t, harness, seen) {
			if row.Type == "scim.user.deactivated" {
				out = append(out, row)
			}
		}
		return out
	}
	if err := service.DeactivateUser(ctx, scimActor, identity.String()); err != nil {
		t.Fatal(err)
	}
	if got := deactivations(); len(got) != 1 {
		t.Fatalf("first deactivation wrote %d rows, want 1", len(got))
	}
	// What the access Reinstate path writes: the user is active again, the SCIM identity is not.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='active',disabled_at=NULL WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if err := service.DeactivateUser(ctx, scimActor, identity.String()); err != nil {
		t.Fatal(err)
	}
	got := deactivations()
	if len(got) != 1 {
		t.Fatalf("deactivation after an Owner reinstated wrote %d rows, want 1", len(got))
	}
	requireNoUUID(t, "actor", got[0].Actor)
	requireUUID(t, "subject", got[0].Subject, user)
	if !reflect.DeepEqual(got[0].Data, map[string]any{"scimCredentialId": actor.String()}) {
		t.Fatalf("data=%v", got[0].Data)
	}
	if err := service.DeactivateUser(ctx, scimActor, identity.String()); err != nil {
		t.Fatal(err)
	}
	if got := deactivations(); len(got) != 0 {
		t.Fatalf("unchanged retry wrote %d rows, want 0", len(got))
	}
}

// An Owner's reinstatement restores only users.state, so the SCIM upsert that
// later re-enables the SCIM and OIDC identities is the reactivation to audit.
func TestSCIMReactivationIsAuditedWhenOnlyTheIdentitiesAreRestored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	actor, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	scimActor := Actor{CredentialID: actor.String()}
	if err := service.DeactivateUser(ctx, scimActor, identity.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='active',disabled_at=NULL WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	seen := map[uuid.UUID]bool{}
	newPrimaryAuditRows(ctx, t, harness, seen)
	input := User{ExternalID: "external-user", UserName: "user@example.test", Active: true}
	if _, err := service.UpsertUser(ctx, scimActor, input); err != nil {
		t.Fatal(err)
	}
	var oidcState string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT o.state FROM oidc_identities o JOIN scim_identities s ON s.oidc_identity_id=o.id WHERE s.id=$1`, identity).Scan(&oidcState); err != nil || oidcState != "active" {
		t.Fatalf("oidc state=%q err=%v, want the upsert to restore it", oidcState, err)
	}
	// The seeded operator has no mapping, so the upsert also demotes it: look
	// only at the reactivation rows.
	var rows []primaryAuditRow
	for _, row := range newPrimaryAuditRows(ctx, t, harness, seen) {
		if row.Type == "scim.user.reactivated" {
			rows = append(rows, row)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("upsert restoring the identities wrote %d scim.user.reactivated rows, want 1", len(rows))
	}
	requireNoUUID(t, "actor", rows[0].Actor)
	requireUUID(t, "subject", rows[0].Subject, user)
	if _, err := service.UpsertUser(ctx, scimActor, input); err != nil {
		t.Fatal(err)
	}
	if rows := newPrimaryAuditRows(ctx, t, harness, seen); len(rows) != 0 {
		t.Fatalf("unchanged upsert wrote %+v, want none", rows)
	}
}
