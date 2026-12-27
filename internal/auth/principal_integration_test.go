package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The resolver must work in real read-only snapshots and both mutation lock
// modes, and must derive authority anew after a database role/state change.
func TestSessionPrincipalPresetContract(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	userID, sessionID := seedSignedInSession(ctx, t, harness, "admin")
	for _, mode := range []LockMode{LockNone, LockUpdate, LockShare} {
		options := pgx.TxOptions{}
		if mode == LockNone {
			options = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
		}
		tx, err := harness.ApplicationPool().BeginTx(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var now time.Time
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		p, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
		if err != nil {
			t.Fatal(err)
		}
		if p.UserID != userID || len(p.Assignments) != 1 || p.Assignments[0].ID != storedAssignmentID(t, harness, userID) ||
			p.Assignments[0].Role != authz.Admin || p.Assignments[0].CustomRoleID.Valid || p.Assignments[0].RoleRevision != 0 ||
			!p.Assignments[0].Capabilities.Has(authz.AccessMutate) || !p.Assignments[0].Capabilities.Has(authz.DeviceRevoke) || p.Assignments[0].Capabilities.Has(authz.ManageAuthenticators) || p.HasPreset(authz.StructuralOwnerPresets()) {
			t.Fatalf("mode %d: wrong preset principal: %+v", mode, p)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	p, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate)
	if err != nil || len(p.Assignments) != 1 || p.Assignments[0].Role != authz.Auditor || p.Assignments[0].Capabilities.Has(authz.AccessMutate) || !p.Assignments[0].Capabilities.Has(authz.ReportsRead) {
		t.Fatalf("current role not resolved: %+v, %v", p, err)
	}
	if _, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sessionID); err != nil {
		t.Fatal(err)
	}
	if _, err = ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("revoked session resolved: %v", err)
	}
}

// A live session belongs to one person. Pairing it with someone else must not
// lend them its proof or its owner's role, in either direction.
func TestSessionPrincipalRefusesAnotherPersonsSession(t *testing.T) {
	harness := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	auditor, auditorSession := seedSignedInSession(ctx, t, harness, "auditor")
	owner, ownerSession := seedSignedInSession(ctx, t, harness, "owner")
	for _, tc := range []struct {
		name          string
		user, session uuid.UUID
		role          authz.Role
	}{
		{"auditor with their own session", auditor, auditorSession, authz.Auditor},
		{"owner with their own session", owner, ownerSession, authz.Owner},
		{"auditor with the owner's session", auditor, ownerSession, ""},
		{"owner with the auditor's session", owner, auditorSession, ""},
	} {
		for _, mode := range []LockMode{LockNone, LockUpdate, LockShare} {
			err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
				principal, err := ResolveSessionPrincipal(ctx, tx, tc.user, tc.session, time.Now(), mode)
				if err == nil && (principal.UserID != tc.user || len(principal.Assignments) != 1 || principal.Assignments[0].Role != tc.role) {
					t.Errorf("%s, mode %d: resolved %+v", tc.name, mode, principal)
				}
				return err
			})
			if tc.role != "" && err != nil || tc.role == "" && !errors.Is(err, ErrSessionUnavailable) {
				t.Errorf("%s, mode %d: %v", tc.name, mode, err)
			}
		}
		err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
			return RequireFreshNativeOwnerSession(ctx, tx, tc.user, tc.session, time.Now())
		})
		if tc.role == authz.Owner && err != nil || tc.role != authz.Owner && !errors.Is(err, ErrSessionUnavailable) {
			t.Errorf("%s: fresh Owner proof = %v", tc.name, err)
		}
	}
}

// PostgreSQL permits infinite session expiries. Resolving them must preserve
// SQL's strict greater-than semantics, not turn valid rows into scan errors.
func TestSessionPrincipalInfinityExpiryContract(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	userID, sessionID := seedSignedInSession(ctx, t, harness, "owner")
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, idle, absolute string
		live                 bool
	}{
		{"positive infinity", "infinity", "infinity", true},
		{"finite idle with infinite absolute", now.Add(time.Hour).Format(time.RFC3339Nano), "infinity", true},
		{"negative infinity idle", "-infinity", "infinity", false},
		{"negative infinity both", "-infinity", "-infinity", false},
		{"finite equality is expired", now.Format(time.RFC3339Nano), "infinity", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=$2::timestamptz, absolute_expires_at=$3::timestamptz WHERE id=$1`, sessionID, tc.idle, tc.absolute); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []LockMode{LockNone, LockUpdate, LockShare} {
				options := pgx.TxOptions{}
				if mode == LockNone {
					options = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
				}
				tx, err := harness.ApplicationPool().BeginTx(ctx, options)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
				if tc.live {
					if err != nil || len(principal.Assignments) != 1 || principal.Assignments[0].Role != authz.Owner || !principal.Assignments[0].Capabilities.Has(authz.FleetRead) {
						t.Errorf("mode %d: live infinite expiry principal=%+v err=%v", mode, principal, err)
					}
				} else if !errors.Is(err, ErrSessionUnavailable) {
					t.Errorf("mode %d: expired infinity/equality err=%v, want unavailable sentinel", mode, err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Administrative capabilities must never manufacture either structural Owner
// predicate, however fresh the Admin's proof.
func TestOwnerHelpersKeepStructuralAuthority(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, role := range []string{"owner", "admin"} {
		userID, sessionID := seedSignedInSession(ctx, t, harness, role)
		err := requireFreshNativeOwner(ctx, harness, userID, sessionID)
		if role == "owner" && err != nil || role != "owner" && !errors.Is(err, ErrSessionUnavailable) {
			t.Errorf("fresh %s: %v", role, err)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		err = RequireOwnerSession(ctx, tx, userID.String(), sessionID.String())
		if role == "owner" && err != nil || role != "owner" && !errors.Is(err, ErrOwnerSessionForbidden) {
			t.Errorf("%s Owner session: %v", role, err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// A proof fresh at request start must not authorize after an authority lock
// wait crosses the freshness boundary.
func TestFreshAuthorityRechecksFreshnessAfterLockWait(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		require func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, time.Time) error
	}{
		{"capability", func(ctx context.Context, tx pgx.Tx, u, s uuid.UUID, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, u, s, now, authz.OperationsCreate)
		}},
		{"structural owner", RequireFreshNativeOwnerSession},
		{"enrollment", func(ctx context.Context, tx pgx.Tx, u, s uuid.UUID, _ time.Time) error {
			_, err := RequireFreshEnrollmentSessionCapability(ctx, tx, u, s, authz.ApproveDeviceEnrollment)
			return err
		}},
		{"enrollment approval", func(ctx context.Context, tx pgx.Tx, u, s uuid.UUID, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, u, s, now, authz.ApproveDeviceEnrollment)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			userID, sessionID := seedSignedInSession(ctx, t, harness, "owner")
			blocker, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			if _, err = blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, userID); err != nil {
				t.Fatal(err)
			}
			var freshAt time.Time
			if err = harness.MigrationPool().QueryRow(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-$2::interval+interval '1 second' WHERE id=$1 RETURNING fresh_at`, sessionID, authz.FreshnessWindow.String()).Scan(&freshAt); err != nil {
				t.Fatal(err)
			}
			waiter, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = waiter.Rollback(ctx) }()
			var now time.Time
			var pid int
			if err = waiter.QueryRow(ctx, `SELECT clock_timestamp(),pg_backend_pid()`).Scan(&now, &pid); err != nil {
				t.Fatal(err)
			}
			if !authz.IsFresh(freshAt, now) {
				t.Fatal("fixture was not fresh before lock wait")
			}
			done := make(chan error, 1)
			go func() { done <- tc.require(ctx, waiter, userID, sessionID, now) }()
			waitForPrincipalBlock(ctx, t, harness, pid, done)
			// The harness allows host/database clock skew. Observe the database
			// crossing its own freshness boundary instead of timing it on the host.
			waitForPrincipalFreshnessBoundary(ctx, t, harness, freshAt.Add(authz.FreshnessWindow))
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
				if !errors.Is(err, ErrSessionUnavailable) {
					t.Fatalf("authority after freshness elapsed during lock wait = %v, want unavailable", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func waitForPrincipalFreshnessBoundary(ctx context.Context, t *testing.T, harness *testdb.Harness, boundary time.Time) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var crossed bool
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT clock_timestamp() >= $1::timestamptz`, boundary).Scan(&crossed); err != nil {
			t.Fatal(err)
		}
		if crossed {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func waitForPrincipalBlock(ctx context.Context, t *testing.T, harness *testdb.Harness, pid int, done <-chan error) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("authority returned before lock wait: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}
