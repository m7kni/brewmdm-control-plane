package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
)

// A user with no console role (a SCIM user with no mapped group, or a just-in-time
// user) resolves to no principal and no browser session on every path, even
// when a session row is still live.
func TestRolelessUserResolvesToNoPrincipalAndNoBrowserSession(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	userID, sessionID := seedSignedInSession(ctx, t, harness, "admin")
	read := func(label string, want error) {
		t.Helper()
		for _, mode := range []LockMode{LockNone, LockUpdate, LockShare} {
			options := pgx.TxOptions{}
			if mode == LockNone {
				options = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
			}
			tx, err := harness.ApplicationPool().BeginTx(ctx, options)
			if err != nil {
				t.Fatal(err)
			}
			// A failed check must not leave locks that stall the harness shutdown.
			t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
			var now time.Time
			if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			_, sessionErr := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
			if !errors.Is(sessionErr, want) && (want != nil || sessionErr != nil) {
				t.Fatalf("%s: ResolveSessionPrincipal mode %d error = %v, want %v", label, mode, sessionErr, want)
			}
			if mode != LockUpdate {
				_, userErr := ResolveActiveUserPrincipal(ctx, tx, userID, mode)
				if !errors.Is(userErr, want) && (want != nil || userErr != nil) {
					t.Fatalf("%s: ResolveActiveUserPrincipal mode %d error = %v, want %v", label, mode, userErr, want)
				}
			}
			_ = tx.Rollback(ctx)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		_, browserErr := authdb.New(tx).GetBrowserSession(ctx, authdb.GetBrowserSessionParams{
			TokenDigest: sessionTestDigest(sessionID, "token"), CsrfDigest: sessionTestDigest(sessionID, "csrf"),
			Now: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
		})
		if want == nil && browserErr != nil || want != nil && !errors.Is(browserErr, pgx.ErrNoRows) {
			t.Fatalf("%s: GetBrowserSession error = %v", label, browserErr)
		}
	}
	read("user with a role", nil)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'operator',true)`, userID); err != nil {
		t.Fatal(err)
	}
	for _, r := range resolveEveryWay(ctx, t, harness, userID, sessionID) {
		if r.err != nil || len(r.principal.Assignments) != 2 || !r.principal.HasPreset([]authz.Role{authz.Admin}) || !r.principal.HasPreset([]authz.Role{authz.Operator}) {
			t.Fatalf("%s lost a stored role: %+v, %v", r.label, r.principal, r.err)
		}
	}
	mustExec(ctx, t, harness.ApplicationPool(), `UPDATE access_assignments SET role_source='scim' WHERE user_id=$1 AND role='operator'`, userID)
	for _, r := range resolveEveryWay(ctx, t, harness, userID, sessionID) {
		if !errors.Is(r.err, ErrSessionUnavailable) || len(r.principal.Assignments) != 0 {
			t.Fatalf("%s combined manual and directory roles: %+v, %v", r.label, r.principal, r.err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM access_assignments WHERE user_id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	read("user with no role", ErrSessionUnavailable)
}
