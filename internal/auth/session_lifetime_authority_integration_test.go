package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Every check that proves a browser session inside a caller's own transaction
// holds it to the lifetimes in force (#1567), so a surface that does not pass
// through the session gate first cannot act on one the settings have ended. The
// stored expiry columns read as live throughout.
func TestInTransactionSessionChecksRefuseASessionTheLifetimesEnded(t *testing.T) {
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	_, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	var userID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT user_id FROM sessions WHERE id = $1`, sessionID).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	custom := seedCustomRoleSession(ctx, t, harness, string(authz.ReportsRead))

	resolve := func(user, session uuid.UUID, mode LockMode) func(context.Context, pgx.Tx, time.Time) error {
		return func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			_, err := ResolveSessionPrincipal(ctx, tx, user, session, now, mode)
			return err
		}
	}
	checks := []struct {
		name  string
		check func(context.Context, pgx.Tx, time.Time) error
	}{
		{"ResolveSessionPrincipal lock-free", resolve(userID, sessionID, LockNone)},
		{"ResolveSessionPrincipal update", resolve(userID, sessionID, LockUpdate)},
		{"ResolveSessionPrincipal share", resolve(userID, sessionID, LockShare)},
		{"ResolveSessionPrincipal custom role lock-free", resolve(custom.user, custom.session, LockNone)},
		{"ResolveSessionPrincipal custom role update", resolve(custom.user, custom.session, LockUpdate)},
		{"RequireSessionCapability", func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireSessionCapability(ctx, tx, userID, sessionID, now, authz.AccessMutate)
		}},
		{"RequireSessionCapabilityRead", func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireSessionCapabilityRead(ctx, tx, userID, sessionID, now, authz.AccessRead)
		}},
		{"RequireRoutineSessionCapability", func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireRoutineSessionCapability(ctx, tx, userID, sessionID, now, authz.AccessMutate)
		}},
		{"RequireFreshSessionCapability", func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireFreshSessionCapability(ctx, tx, userID, sessionID, now, authz.AccessMutate)
		}},
		{"RequireFreshEnrollmentSessionCapability", func(ctx context.Context, tx pgx.Tx, _ time.Time) error {
			_, err := RequireFreshEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.DeviceRevoke)
			return err
		}},
		{"RequireFreshNativeOwnerSession", func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireFreshNativeOwnerSession(ctx, tx, userID, sessionID, now)
		}},
		{"RequireFreshGeneralSession", func(ctx context.Context, tx pgx.Tx, now time.Time) error {
			return RequireFreshGeneralSession(ctx, tx, userID, sessionID, now)
		}},
		{"RequireOwnerSession", func(ctx context.Context, tx pgx.Tx, _ time.Time) error {
			return RequireOwnerSession(ctx, tx, userID.String(), sessionID.String())
		}},
	}
	run := func(t *testing.T, check func(context.Context, pgx.Tx, time.Time) error) error {
		t.Helper()
		return inStepUpTx(ctx, t, harness, func(ctx context.Context, tx pgx.Tx) error {
			return check(ctx, tx, databaseNowForTest(ctx, t, tx))
		})
	}
	for _, age := range []struct {
		name                    string
		createdAgo, lastSeenAgo time.Duration
		idle, absolute          time.Duration
	}{
		{"idle 20 minutes under a 5-minute timeout", time.Hour, 20 * time.Minute, 5 * time.Minute, 12 * time.Hour},
		{"10 hours old under a 1-hour lifetime", 10 * time.Hour, time.Minute, 30 * time.Minute, time.Hour},
	} {
		ageBrowserSession(ctx, t, harness, sessionID, age.createdAgo, age.lastSeenAgo)
		ageBrowserSession(ctx, t, harness, custom.session, age.createdAgo, age.lastSeenAgo)
		for _, check := range checks {
			t.Run(age.name+"/"+check.name, func(t *testing.T) {
				useLifetimes(t, 30*time.Minute, 12*time.Hour)
				if err := run(t, check.check); err != nil {
					t.Fatalf("a session live under the lifetimes in force was refused: %v", err)
				}
				useLifetimes(t, age.idle, age.absolute)
				if err := run(t, check.check); !errors.Is(err, ErrSessionUnavailable) && !errors.Is(err, ErrOwnerSessionUnavailable) {
					t.Fatalf("an ended session: error = %v, want unavailable", err)
				}
				previous := UseGeneralSessionLifetimes(func(context.Context, pgx.Tx) (GeneralSessionLifetimes, error) {
					return GeneralSessionLifetimes{}, errors.New("settings store down")
				})
				t.Cleanup(func() { UseGeneralSessionLifetimes(previous) })
				if err := run(t, check.check); err == nil {
					t.Fatal("unreadable lifetimes did not refuse the session")
				}
			})
		}
	}
}

// GetBrowserSession first reads without a lock, so another request can renew
// or revoke the session before the end it saw would be stored. A renewed
// session stays live and a revoked one is simply signed out.
func TestBrowserSessionReadNeverEndsASessionAnotherRequestRenewedOrRevoked(t *testing.T) {
	ctx := context.Background()
	harness := startAuthSchema(t)
	store := NewStore(harness.ApplicationPool())
	for _, tc := range []struct {
		name          string
		concurrently  string
		authenticated bool
		reason        SessionEndReason
	}{
		{"renewed", `UPDATE sessions SET last_seen_at = statement_timestamp(), idle_expires_at = statement_timestamp() + interval '15 minutes' WHERE id = $1`, true, ""},
		{"revoked", `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, false, ""},
		{"ended by another request", `UPDATE sessions SET idle_expires_at = last_seen_at + interval '15 minutes' WHERE id = $1`, false, SessionEndedIdleTimeout},
		{"untouched", "", false, SessionEndedIdleTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
			ageBrowserSession(ctx, t, harness, sessionID, time.Hour, 20*time.Minute)
			reads := 0
			previous := UseGeneralSessionLifetimes(func(ctx context.Context, _ pgx.Tx) (GeneralSessionLifetimes, error) {
				// The unlocked read has happened; another request commits now.
				if reads++; reads == 1 && tc.concurrently != "" {
					if _, err := harness.ApplicationPool().Exec(ctx, tc.concurrently, sessionID); err != nil {
						return GeneralSessionLifetimes{}, err
					}
				}
				return GeneralSessionLifetimes{Idle: 15 * time.Minute, Absolute: 12 * time.Hour}, nil
			})
			t.Cleanup(func() { UseGeneralSessionLifetimes(previous) })
			view, err := store.GetBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
			if err != nil || view.Authenticated != tc.authenticated || view.EndReason != tc.reason {
				t.Fatalf("GetBrowserSession() = %#v, %v; want authenticated %t, reason %q", view, err, tc.authenticated, tc.reason)
			}
			idle, _, lastSeen, _ := readSessionExpiry(ctx, t, harness, sessionID)
			if tc.authenticated && (!view.IdleExpiresAt.Equal(idle) || !idle.After(time.Now())) {
				t.Fatalf("renewed session idle end = %s (view %s); it must keep its renewal", idle, view.IdleExpiresAt)
			}
			if tc.name == "untouched" && !idle.Equal(lastSeen.Add(15*time.Minute)) {
				t.Fatalf("ended session idle end = %s, want last seen + 15 minutes", idle)
			}
		})
	}
}
