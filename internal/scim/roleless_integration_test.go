package scim

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// roleOf reads a user's role: nil is a user with no console role.
func roleOf(ctx context.Context, t *testing.T, harness *testdb.Harness, user uuid.UUID) *string {
	t.Helper()
	var role *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1) FROM users WHERE id=$1`, user).Scan(&role); err != nil {
		t.Fatal(err)
	}
	return role
}

func requireRole(ctx context.Context, t *testing.T, harness *testdb.Harness, label string, user uuid.UUID, want string) {
	t.Helper()
	role := roleOf(ctx, t, harness, user)
	switch {
	case want == "" && role != nil:
		t.Fatalf("%s: role=%q, want no role", label, *role)
	case want != "" && (role == nil || *role != want):
		t.Fatalf("%s: role=%v, want %q", label, role, want)
	}
}

func liveSessions(ctx context.Context, t *testing.T, harness *testdb.Harness, user uuid.UUID) int {
	t.Helper()
	var live int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL`, user).Scan(&live); err != nil {
		t.Fatal(err)
	}
	return live
}

// #1589 AC1 and AC3: a correlated user whose groups map to no console role has
// no role, loses its sessions, stays active, and the removal is audited once.
func TestSCIMUserWithNoMappedGroupHasNoConsoleRole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	owner, user, _ := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	seedSCIMOwnerSession(ctx, t, harness, user, false)
	if live := liveSessions(ctx, t, harness, user); live != 1 {
		t.Fatalf("seeded sessions=%d, want 1", live)
	}
	seen := map[uuid.UUID]bool{}
	actor := Actor{CredentialID: owner.String()}
	input := User{ExternalID: "external-user", UserName: "user@example.test", Active: true}
	if _, err := service.UpsertUser(ctx, actor, input); err != nil {
		t.Fatal(err)
	}
	requireRole(ctx, t, harness, "unmapped user", user, "")
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM users WHERE id=$1`, user).Scan(&state); err != nil || state != "active" {
		t.Fatalf("state=%q err=%v, want an active user", state, err)
	}
	if live := liveSessions(ctx, t, harness, user); live != 0 {
		t.Fatalf("sessions after role removal=%d, want 0", live)
	}
	rows := newPrimaryAuditRows(ctx, t, harness, seen)
	if len(rows) != 1 || rows[0].Type != "scim.user.role-changed" {
		t.Fatalf("audit rows=%+v, want one scim.user.role-changed", rows)
	}
	requireUUID(t, "role-removal subject", rows[0].Subject, user)
	requireNoUUID(t, "role-removal actor", rows[0].Actor)
	if want := map[string]any{"scimCredentialId": owner.String()}; !reflect.DeepEqual(rows[0].Data, want) {
		t.Fatalf("role-removal data=%v, want %v", rows[0].Data, want)
	}
	// A repeat changes nothing and audits nothing.
	if _, err := service.UpsertUser(ctx, actor, input); err != nil {
		t.Fatal(err)
	}
	requireRole(ctx, t, harness, "repeat", user, "")
	if again := newPrimaryAuditRows(ctx, t, harness, seen); len(again) != 0 {
		t.Fatalf("repeat wrote audit rows %+v", again)
	}
	// The database also refuses a general session for the role-less user.
	var pgErr *pgconn.PgError
	_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES ($1,'general',sha256('t'),sha256('c'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, user)
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "sessions_user_role_check" {
		t.Fatalf("session insert for a role-less user error=%v, want sessions_user_role_check", err)
	}
}

// #1589 AC2 and AC4: a mapped user keeps the mapped role, and loses it again
// when the group goes, with the user's sessions ended.
func TestSCIMMappedUserKeepsRoleAndLosesItWhenUnmapped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := scimHarness(t)
	owner, user, identity := seedSCIMIdentity(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	ownerSession := seedSCIMOwnerSession(ctx, t, harness, owner, true)
	actor := Actor{CredentialID: owner.String()}
	for _, role := range []ProvisionedRole{RoleAdmin, RoleOperator, RoleAuditor} {
		if err := setFleetMapping(ctx, service, ownerSession, "managed-group", role); err != nil {
			t.Fatal(err)
		}
		group := Group{ID: "managed-group", DisplayName: "Managed", Members: []string{identity.String()}}
		if _, err := service.ReplaceGroup(ctx, actor, group); err != nil {
			t.Fatal(err)
		}
		requireRole(ctx, t, harness, "mapped "+string(role), user, string(role))
		if _, err := service.UpsertUser(ctx, actor, User{ExternalID: "external-user", UserName: "user@example.test", Active: true}); err != nil {
			t.Fatal(err)
		}
		requireRole(ctx, t, harness, "mapped "+string(role)+" after upsert", user, string(role))
		// Emptying the group removes the mapping's reach: no role at all, and
		// the user's session goes with it.
		seedSCIMOwnerSession(ctx, t, harness, user, false)
		if live := liveSessions(ctx, t, harness, user); live != 1 {
			t.Fatalf("sessions before unmapping=%d, want 1", live)
		}
		empty := Group{ID: "managed-group", DisplayName: "Managed", Members: []string{}}
		if _, err := service.ReplaceGroup(ctx, actor, empty); err != nil {
			t.Fatal(err)
		}
		requireRole(ctx, t, harness, "unmapped after "+string(role), user, "")
		if live := liveSessions(ctx, t, harness, user); live != 0 {
			t.Fatalf("sessions after unmapping=%d, want 0", live)
		}
	}
}
