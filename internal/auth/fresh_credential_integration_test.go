package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSessionCapabilityAuthorityUsesDatabaseRoleAndSessionState(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()

	tests := []struct {
		role       string
		capability authz.Capability
		allowed    bool
	}{
		{role: "owner", capability: authz.GovernanceMutate, allowed: true},
		{role: "admin", capability: authz.AccessMutate, allowed: true},
		{role: "admin", capability: authz.DeviceRevoke, allowed: false},
		{role: "operator", capability: authz.OperationsCreate, allowed: true},
		{role: "operator", capability: authz.AccessRead, allowed: false},
		{role: "auditor", capability: authz.OperationsRead, allowed: true},
		{role: "auditor", capability: authz.OperationsCancel, allowed: false},
	}
	for _, test := range tests {
		t.Run(test.role+"/"+string(test.capability), func(t *testing.T) {
			userID, sessionID := seedSignedInSession(ctx, t, harness, test.role)
			err := requireSessionCapability(ctx, harness, userID, sessionID, test.capability)
			if test.allowed && err != nil {
				t.Fatalf("RequireSessionCapability() error = %v", err)
			}
			if !test.allowed && !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("RequireSessionCapability() error = %v, want unavailable", err)
			}
		})
	}

	t.Run("caller role spoofing", func(t *testing.T) {
		operatorID, operatorSession := seedSignedInSession(ctx, t, harness, "operator")
		if err := requireSessionCapability(ctx, harness, operatorID, operatorSession, authz.AccessMutate); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("spoofed AccessMutate authority = %v, want unavailable", err)
		}
	})

	t.Run("recovery revoked and disabled", func(t *testing.T) {
		for _, state := range []struct {
			name     string
			scope    string
			revoked  bool
			disabled bool
		}{
			{name: "recovery", scope: "recovery"},
			{name: "revoked", scope: "general", revoked: true},
			{name: "disabled", scope: "general", disabled: true},
		} {
			t.Run(state.name, func(t *testing.T) {
				userID, sessionID := seedUnboundSession(ctx, t, harness, "admin", state.scope)
				if state.scope == "general" {
					testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
				} else {
					testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), userID)
				}
				if state.revoked {
					if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sessionID); err != nil {
						t.Fatal(err)
					}
				}
				if state.disabled {
					if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled' WHERE id=$1`, userID); err != nil {
						t.Fatal(err)
					}
				}
				if err := requireSessionCapability(ctx, harness, userID, sessionID, authz.AccessMutate); !errors.Is(err, ErrSessionUnavailable) {
					t.Fatalf("authority = %v, want unavailable", err)
				}
			})
		}
	})
}

func TestActiveUserCapabilityAuthorityUsesCurrentDatabaseRoleAndState(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()

	for _, test := range []struct {
		name       string
		role       string
		capability authz.Capability
		allowed    bool
	}{
		{name: "operator creates", role: "operator", capability: authz.OperationsCreate, allowed: true},
		{name: "auditor cannot create", role: "auditor", capability: authz.OperationsCreate, allowed: false},
		{name: "admin manages groups", role: "admin", capability: authz.DeviceGroupsManage, allowed: true},
		{name: "operator cannot manage groups", role: "operator", capability: authz.DeviceGroupsManage, allowed: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			userID, _ := seedSignedInSession(ctx, t, harness, test.role)
			err := requireActiveUserCapability(ctx, harness, userID, test.capability)
			if test.allowed && err != nil {
				t.Fatalf("RequireActiveUserCapability() error = %v", err)
			}
			if !test.allowed && !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("RequireActiveUserCapability() error = %v, want unavailable", err)
			}
		})
	}

	disabledID, _ := seedSignedInSession(ctx, t, harness, "owner")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled' WHERE id=$1`, disabledID); err != nil {
		t.Fatal(err)
	}
	if err := requireActiveUserCapability(ctx, harness, disabledID, authz.OperationsCreate); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("disabled user authority = %v, want unavailable", err)
	}
}

func TestReadSessionCapabilityAuthorityWorksInsideReadOnlyRepeatableRead(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	userID, sessionID := seedSignedInSession(ctx, t, harness, "auditor")

	err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return RequireSessionCapabilityRead(ctx, tx, userID, sessionID, now, authz.FleetMetadataRead)
	})
	if err != nil {
		t.Fatalf("RequireSessionCapabilityRead() in read-only Repeatable Read = %v", err)
	}

	err = storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return RequireSessionCapabilityRead(ctx, tx, userID, sessionID, now, authz.FleetMetadataManage)
	})
	if !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("read helper granted auditor metadata mutation authority: %v", err)
	}
}

func TestFreshSessionCapabilityNeedsARecentProviderProof(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()

	for _, role := range []string{"owner", "admin", "operator"} {
		t.Run(role, func(t *testing.T) {
			userID, sessionID := seedSignedInSession(ctx, t, harness, role)
			if err := requireFreshSessionCapability(ctx, harness, userID, sessionID, authz.OperationsCreate); err != nil {
				t.Fatalf("fresh %s OperationsCreate authority = %v", role, err)
			}
		})
	}

	auditorID, auditorSession := seedSignedInSession(ctx, t, harness, "auditor")
	if err := requireFreshSessionCapability(ctx, harness, auditorID, auditorSession, authz.OperationsCreate); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("fresh auditor OperationsCreate authority = %v, want unavailable", err)
	}

	adminID, adminSession := seedSignedInSession(ctx, t, harness, "admin")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, adminSession); err != nil {
		t.Fatal(err)
	}
	if err := requireFreshSessionCapability(ctx, harness, adminID, adminSession, authz.OperationsCreate); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("stale admin OperationsCreate authority = %v, want unavailable", err)
	}
}

func TestSessionStepUpProvenanceIsGeneralOnlyAndItsUsersOwn(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID); err != nil {
		t.Fatalf("seed provenance Owner: %v", err)
	}
	connectionID := seedOIDCSessionConnection(ctx, t, harness)
	identityID := seedOIDCSessionIdentity(ctx, t, harness, connectionID, userID)
	insert := `INSERT INTO sessions (
    user_id, scope, oidc_identity_id, token_digest, csrf_digest,
    fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at
) VALUES ($1, $2, $3, $4, $5, clock_timestamp(), clock_timestamp(),
    clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`
	_, err := harness.ApplicationPool().Exec(ctx, insert, userID, "recovery", identityID, digestByte(23), digestByte(24))
	var refusal *pgconn.PgError
	if !errors.As(err, &refusal) || refusal.ConstraintName != "sessions_recovery_names_no_identity" {
		t.Fatalf("recovery session with OIDC step-up provenance = %v, want the recovery scope check", err)
	}
	otherUserID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, otherUserID); err != nil {
		t.Fatalf("seed mismatched provenance user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, insert, otherUserID, "general", identityID, digestByte(25), digestByte(26)); err == nil {
		t.Fatal("session accepted OIDC identity provenance belonging to another user")
	}
}

// The Owner step-up rests on the active identity that proved this session
// (#1668). An Owner who holds one gains nothing from it on another session.
func TestFreshOwnerAuthorityRequiresTheSessionsActiveIdentity(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()

	activeOwner, activeSession := seedSignedInSession(ctx, t, harness, "owner")
	if err := requireFreshNativeOwner(ctx, harness, activeOwner, activeSession); err != nil {
		t.Fatalf("signed-in Owner authority = %v", err)
	}

	unprovedOwner, unprovedSession := seedUnboundSession(ctx, t, harness, "owner", "general")
	recoveryOwner, recoverySession := seedUnboundSession(ctx, t, harness, "owner", "recovery")
	for _, user := range []uuid.UUID{unprovedOwner, recoveryOwner} {
		testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), user)
	}
	endedOwner, endedSession := seedSignedInSession(ctx, t, harness, "owner")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE user_id=$1`, endedOwner); err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		name          string
		user, session uuid.UUID
	}{
		{"unproved", unprovedOwner, unprovedSession},
		{"recovery", recoveryOwner, recoverySession},
		{"ended identity", endedOwner, endedSession},
	} {
		if err := requireFreshNativeOwner(ctx, harness, refused.user, refused.session); !errors.Is(err, ErrSessionUnavailable) {
			t.Errorf("%s session authority = %v, want unavailable", refused.name, err)
		}
	}
}

// The identity is read after the user's lock, so one that ends while the check
// waits for that lock is refused.
func TestFreshOwnerAuthorityFailsWhenTheIdentityEndsDuringItsLockWait(t *testing.T) {
	harness := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	userID, sessionID := seedSignedInSession(ctx, t, harness, "owner")

	disabler, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin identity end: %v", err)
	}
	defer func() { _ = disabler.Rollback(ctx) }()
	if _, err := disabler.Exec(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		t.Fatalf("lock user: %v", err)
	}

	waiter, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin authority check: %v", err)
	}
	defer func() { _ = waiter.Rollback(ctx) }()
	var now time.Time
	var pid int
	if err := waiter.QueryRow(ctx, `SELECT clock_timestamp(), pg_backend_pid()`).Scan(&now, &pid); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- RequireFreshNativeOwnerSession(ctx, waiter, userID, sessionID, now) }()
	waitForPrincipalBlock(ctx, t, harness, pid, result)
	if _, err := disabler.Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`, userID); err != nil {
		t.Fatalf("end identity: %v", err)
	}
	if err := disabler.Commit(ctx); err != nil {
		t.Fatalf("commit identity end: %v", err)
	}
	if err := <-result; !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("authority after the identity ended = %v, want unavailable", err)
	}
}

func TestEnrollmentAuthorityShareLocksSerializeAuthorityChanges(t *testing.T) {
	tests := []struct {
		name   string
		update func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) error
	}{
		{name: "session revocation", update: func(ctx context.Context, tx pgx.Tx, _, sessionID uuid.UUID) error {
			_, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sessionID)
			return err
		}},
		{name: "role demotion", update: func(ctx context.Context, tx pgx.Tx, userID, _ uuid.UUID) error {
			_, err := tx.Exec(ctx, `UPDATE users SET role='admin' WHERE id=$1`, userID)
			return err
		}},
		// A deactivation disables the user before the identity, so the user row
		// holds it off (#1668).
		{name: "identity end", update: func(ctx context.Context, tx pgx.Tx, userID, _ uuid.UUID) error {
			if _, err := tx.Exec(ctx, `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, userID); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, userID)
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := startAuthSchema(t)
			ctx := context.Background()
			userID, sessionID := seedSignedInSession(ctx, t, harness, "owner")
			authorityTx, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = authorityTx.Rollback(ctx) }()
			if _, err := RequireFreshEnrollmentSessionCapability(ctx, authorityTx, userID, sessionID, authz.ApproveDeviceEnrollment); err != nil {
				t.Fatal(err)
			}
			changer, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = changer.Rollback(ctx) }()
			var pid int
			if err := changer.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- test.update(ctx, changer, userID, sessionID) }()
			deadline := time.Now().Add(10 * time.Second)
			for {
				select {
				case err := <-done:
					t.Fatalf("authority change completed before transaction end: %v", err)
				default:
				}
				var waiting bool
				if err := harness.MigrationPool().QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1)) > 0`, pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("authority change never waited on enrollment FOR SHARE lock")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := authorityTx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := changer.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := requireEnrollmentSessionCapability(ctx, harness, userID, sessionID); !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("authority after change=%v, want unavailable", err)
			}
		})
	}
}

// A connection's retirement revokes its sessions in the same transaction, so
// the session row holds it off (#1668).
func TestEnrollmentAuthorityShareLocksSerializeOIDCRetirement(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, userID); err != nil {
		t.Fatal(err)
	}
	connectionID := seedOIDCSessionConnection(ctx, t, harness)
	identityID := seedOIDCSessionIdentity(ctx, t, harness, connectionID, userID)
	mintTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := MintOIDCGeneralSessionV1(ctx, mintTx, userID, identityID, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := mintTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	sessionID := uuid.MustParse(minted.Session.ID)
	authorityTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authorityTx.Rollback(ctx) }()
	if _, err := RequireFreshEnrollmentSessionCapability(ctx, authorityTx, userID, sessionID, authz.ApproveDeviceEnrollment); err != nil {
		t.Fatal(err)
	}
	changer, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = changer.Rollback(ctx) }()
	var pid int
	if err := changer.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, updateErr := changer.Exec(ctx, `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, connectionID)
		if updateErr == nil {
			_, updateErr = changer.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE oidc_identity_id=$1`, identityID)
		}
		done <- updateErr
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("OIDC retirement completed before transaction end: %v", err)
		default:
		}
		var waiting bool
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1)) > 0`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("OIDC retirement never waited on enrollment FOR SHARE lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := authorityTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := changer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := requireEnrollmentSessionCapability(ctx, harness, userID, sessionID); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("OIDC authority after retirement=%v, want unavailable", err)
	}
}

func digestByte(value byte) []byte {
	return bytes.Repeat([]byte{value}, 32)
}

// seedSignedInSession is seedUnboundSession for a general session signed in
// through the provider, with a fresh proof.
func seedSignedInSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, sessionID := seedUnboundSession(ctx, t, harness, role, "general")
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return userID, sessionID
}

// seedUnboundSession seeds a user and a session that nothing proved.
func seedUnboundSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role, scope string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID := uuid.New()
	sessionID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, $2, 'active')`, userID, role); err != nil {
		t.Fatalf("seed unbound session user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (
    id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at,
    last_seen_at, idle_expires_at, absolute_expires_at
) VALUES ($1, $2, $3, $4, $5, clock_timestamp(), clock_timestamp(),
    clock_timestamp(), clock_timestamp() + interval '1 hour',
    clock_timestamp() + interval '2 hours')`,
		sessionID, userID, scope, sessionTestDigest(sessionID, "token"), sessionTestDigest(sessionID, "csrf")); err != nil {
		t.Fatalf("seed unbound session: %v", err)
	}
	return userID, sessionID
}

func sessionTestDigest(sessionID uuid.UUID, purpose string) []byte {
	digest := sha256.Sum256([]byte(sessionID.String() + "\x00" + purpose))
	return digest[:]
}

func requireFreshNativeOwner(ctx context.Context, harness *testdb.Harness, userID, sessionID uuid.UUID) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return RequireFreshNativeOwnerSession(ctx, tx, userID, sessionID, now)
	})
}

func requireSessionCapability(ctx context.Context, harness *testdb.Harness, userID, sessionID uuid.UUID, capability authz.Capability) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return RequireSessionCapability(ctx, tx, userID, sessionID, now, capability)
	})
}

func requireFreshSessionCapability(ctx context.Context, harness *testdb.Harness, userID, sessionID uuid.UUID, capability authz.Capability) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return RequireFreshSessionCapability(ctx, tx, userID, sessionID, now, capability)
	})
}

func requireEnrollmentSessionCapability(ctx context.Context, harness *testdb.Harness, userID, sessionID uuid.UUID) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := RequireFreshEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.ApproveDeviceEnrollment)
		return err
	})
}

func requireActiveUserCapability(ctx context.Context, harness *testdb.Harness, userID uuid.UUID, capability authz.Capability) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return RequireActiveUserCapability(ctx, tx, userID, capability)
	})
}
