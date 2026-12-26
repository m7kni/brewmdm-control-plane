package scim

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// An Owner rotates the bearer or maps a group while signing in again. The
// sign-in holds the connection before the mutation reaches it, and takes the
// user only once the mutation waits for it. A mutation that took the user first
// would now hold what the sign-in needs, and Postgres would abort one of them
// (#1669). Both the passkey and the OIDC composition take the actor's user.
func TestOwnerSCIMMutationsDoNotDeadlockASignIn(t *testing.T) {
	t.Parallel()
	harness := scimHarness(t)
	actor, _, _ := seedSCIMIdentity(t.Context(), t, harness)
	owner := seedSCIMOwnerSession(t.Context(), t, harness, actor, true)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	identity := testdb.EnsureIdentity(t.Context(), t, harness.ApplicationPool(), actor)
	mutations := func(t *testing.T, ctx context.Context, group string) {
		t.Run("rotation", func(t *testing.T) {
			var bearer string
			signInRace(t, harness, actor, identity, func() (err error) {
				bearer, err = service.RotateBearer(ctx, owner)
				return err
			})
			if _, ok := service.VerifyBearer(t.Context(), bearer); !ok {
				t.Error("the rotated bearer does not authenticate")
			}
		})
		t.Run("first mapping of a group", func(t *testing.T) {
			signInRace(t, harness, actor, identity, func() error {
				return setFleetMapping(ctx, service, owner, group, RoleAuditor)
			})
			var role string
			if err := harness.ApplicationPool().QueryRow(t.Context(), `SELECT role FROM scim_group_role_mappings WHERE external_group_id=$1`, group).Scan(&role); err != nil || role != string(RoleAuditor) {
				t.Errorf("mapped role = %q, %v, want %s", role, err, RoleAuditor)
			}
		})
	}
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.ID)
	t.Run("OIDC session", func(t *testing.T) {
		mutations(t, t.Context(), "oidc-group")
	})
}

// Locking the connection first must not tell an actor who may not rotate
// whether a provider is configured.
func TestRotationReportsAMissingConnectionOnlyToAnAuthorisedActor(t *testing.T) {
	t.Parallel()
	harness := scimHarness(t)
	actor, member, _ := seedSCIMIdentity(t.Context(), t, harness)
	owner := seedSCIMOwnerSession(t.Context(), t, harness, actor, true)
	operator := seedSCIMOwnerSession(t.Context(), t, harness, member, true)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(t.Context(), `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	if token, err := service.RotateBearer(t.Context(), operator); !errors.Is(err, ErrForbidden) || token != "" {
		t.Errorf("operator rotation without a connection = %v, want forbidden", err)
	}
	// With no provider there is no sign-in, so the Owner holds no authority
	// either (#1668).
	if token, err := service.RotateBearer(t.Context(), owner); !errors.Is(err, ErrForbidden) || token != "" {
		t.Errorf("Owner rotation without a connection = %v, want forbidden", err)
	}
}

// signInRace runs mutate against a sign-in of the same Owner that already holds
// the connection, then completes the sign-in once mutate waits for it. Both
// must commit.
func signInRace(t *testing.T, harness *testdb.Harness, user, identity uuid.UUID, mutate func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	signIn, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signIn.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := signIn.Exec(ctx, `SELECT id FROM oidc_connections WHERE state = 'active' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	mutated := make(chan error, 1)
	go func() { mutated <- mutate() }()
	for waiting := false; !waiting; {
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, signIn.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-mutated:
			t.Fatalf("mutation finished before it waited for the sign-in: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	minted, signInErr := auth.MintOIDCGeneralSessionV1(ctx, signIn, user, identity, rand.Reader)
	if signInErr == nil {
		signInErr = signIn.Commit(ctx)
	} else {
		_ = signIn.Rollback(ctx)
	}
	if err := <-mutated; err != nil || signInErr != nil {
		t.Fatalf("mutation = %v, sign-in = %v, want both to commit", err, signInErr)
	}
	var sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE id=$1 AND oidc_identity_id=$2 AND revoked_at IS NULL`, minted.Session.ID, identity).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatalf("signed-in sessions = %d, %v, want 1", sessions, err)
	}
}
