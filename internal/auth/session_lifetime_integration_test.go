package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// useLifetimes installs a fixed lifetime source for one test and restores the
// previous one when it ends. Tests that call it never run in parallel.
func useLifetimes(t *testing.T, idle, absolute time.Duration) {
	t.Helper()
	previous := UseGeneralSessionLifetimes(func(context.Context, pgx.Tx) (GeneralSessionLifetimes, error) {
		return GeneralSessionLifetimes{Idle: idle, Absolute: absolute}, nil
	})
	t.Cleanup(func() { UseGeneralSessionLifetimes(previous) })
}

// ageBrowserSession makes a seeded general session look as it would after a
// sign-in createdAgo ago and a last request lastSeenAgo ago under the shipped
// 30-minute idle and 12-hour absolute lifetimes.
func ageBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID uuid.UUID, createdAgo, lastSeenAgo time.Duration) {
	t.Helper()
	protocol := ProtocolGeneralSessionLifetimes()
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions
SET created_at = clock_timestamp() - make_interval(secs => $2),
    last_seen_at = clock_timestamp() - make_interval(secs => $3),
    absolute_expires_at = clock_timestamp() - make_interval(secs => $2) + make_interval(secs => $4),
    idle_expires_at = clock_timestamp() - make_interval(secs => $3) + make_interval(secs => $5)
WHERE id = $1`, sessionID, createdAgo.Seconds(), lastSeenAgo.Seconds(), protocol.Absolute.Seconds(), protocol.Idle.Seconds()); err != nil {
		t.Fatalf("age session: %v", err)
	}
}

func readSessionExpiry(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID uuid.UUID) (idle, absolute, lastSeen, created time.Time) {
	t.Helper()
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT idle_expires_at, absolute_expires_at, last_seen_at, created_at FROM sessions WHERE id = $1`, sessionID).Scan(&idle, &absolute, &lastSeen, &created); err != nil {
		t.Fatalf("read session expiry: %v", err)
	}
	return idle.UTC(), absolute.UTC(), lastSeen.UTC(), created.UTC()
}

func requireSessionRefusedWith(ctx context.Context, t *testing.T, store *Store, credentials SessionCredentials, want obs.AuthenticationCause) {
	t.Helper()
	loggedCtx, causes := captureSessionCauses(t)
	_ = ctx
	if _, err := store.AuthorizeSession(loggedCtx, credentials.SessionToken, credentials.CSRFToken, GeneralSession); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("AuthorizeSession() error = %v, want ErrSessionUnavailable", err)
	}
	got, _ := causes()
	if cause := onlySessionCause(t, got); cause != want {
		t.Fatalf("refusal cause = %q, want %q", cause, want)
	}
}

// #1567 AC1 and AC2: a session signed in under the shipped 30-minute idle
// timeout, idle for 20 minutes, is still live under the shipped lifetime. Once
// an Owner sets a 15-minute idle timeout, its next request ends it, the end is
// recorded so it stays ended when the timeout is lengthened again, and the
// browser that still presents it is told it timed out.
func TestOwnerSetIdleTimeoutEndsAnExistingSessionAtItsNextRequest(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	ageBrowserSession(ctx, t, harness, sessionID, time.Hour, 20*time.Minute)

	if _, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession); err != nil {
		t.Fatalf("under the shipped lifetimes a 20-minute idle session must be live: %v", err)
	}
	ageBrowserSession(ctx, t, harness, sessionID, time.Hour, 20*time.Minute)

	useLifetimes(t, 15*time.Minute, 12*time.Hour)
	requireSessionRefusedWith(ctx, t, store, credentials, obs.CauseSessionIdleTimeout)
	idle, absolute, lastSeen, _ := readSessionExpiry(ctx, t, harness, sessionID)
	if !idle.Equal(lastSeen.Add(15*time.Minute)) || !idle.Before(absolute) {
		t.Fatalf("ended session idle expiry = %s (last seen %s, absolute %s), want last seen + 15 minutes", idle, lastSeen, absolute)
	}
	view, err := store.GetBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil || view.Authenticated || view.EndReason != SessionEndedIdleTimeout {
		t.Fatalf("GetBrowserSession() = %#v, %v; want an anonymous view ended by idle timeout", view, err)
	}

	// Lengthening the timeout again never revives an ended session.
	useLifetimes(t, time.Hour, 12*time.Hour)
	requireSessionRefusedWith(ctx, t, store, credentials, obs.CauseSessionNotFound)
	if _, _, err := store.RefreshBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("RefreshBrowserSession() on an ended session error = %v", err)
	}
	if view, err := store.GetBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken); err != nil || view.Authenticated || view.EndReason != SessionEndedIdleTimeout {
		t.Fatalf("GetBrowserSession() after lengthening = %#v, %v", view, err)
	}
}

// #1567 AC2: a shorter absolute lifetime ends a session already older than it
// at its next request, however active it is, and says so.
func TestOwnerSetAbsoluteLifetimeEndsOlderSessionsAtTheirNextRequest(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	ageBrowserSession(ctx, t, harness, sessionID, 2*time.Hour, time.Minute)

	useLifetimes(t, 30*time.Minute, time.Hour)
	view, err := store.GetBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil || view.Authenticated || view.EndReason != SessionEndedAbsoluteLifetime {
		t.Fatalf("GetBrowserSession() = %#v, %v; want an anonymous view ended by the absolute lifetime", view, err)
	}
	idle, absolute, _, created := readSessionExpiry(ctx, t, harness, sessionID)
	if !absolute.Equal(created.Add(time.Hour)) || !idle.Equal(absolute) {
		t.Fatalf("ended session idle/absolute = %s/%s, want both at created + 1 hour (%s)", idle, absolute, created.Add(time.Hour))
	}
	requireSessionRefusedWith(ctx, t, store, credentials, obs.CauseSessionNotFound)
}

// #1567 AC1: new sessions are issued with the lifetimes in force, every
// renewing request and refresh slides by the idle timeout in force, and a
// longer absolute lifetime never extends a session already issued.
func TestOwnerSetLifetimesIssueAndRenewSessions(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	user := seedOwner(ctx, t, harness)
	useLifetimes(t, 10*time.Minute, 2*time.Hour)
	credentials, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := mintTestSession(ctx, harness, user, credentials)
	if err != nil {
		t.Fatalf("mint session: %v", err)
	}
	sessionID := uuid.MustParse(minted.ID)
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	idle, absolute, _, created := readSessionExpiry(ctx, t, harness, sessionID)
	if !idle.Equal(created.Add(10*time.Minute)) || !absolute.Equal(created.Add(2*time.Hour)) || minted.IdleRemaining != 10*time.Minute {
		t.Fatalf("minted idle/absolute = %s/%s (created %s, remaining %s), want +10 minutes and +2 hours", idle, absolute, created, minted.IdleRemaining)
	}

	authorized, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
	if err != nil {
		t.Fatalf("AuthorizeSession: %v", err)
	}
	idle, _, lastSeen, _ := readSessionExpiry(ctx, t, harness, sessionID)
	if !idle.Equal(lastSeen.Add(10*time.Minute)) || authorized.IdleRemaining != 10*time.Minute || !authorized.ExpiresAt.Equal(absolute) {
		t.Fatalf("renewed idle = %s (last seen %s), session %#v; want a 10-minute slide under the same absolute end", idle, lastSeen, authorized)
	}

	useLifetimes(t, 20*time.Minute, 24*time.Hour)
	refreshed, view, err := store.RefreshBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil {
		t.Fatalf("RefreshBrowserSession: %v", err)
	}
	idle, stillAbsolute, lastSeen, _ := readSessionExpiry(ctx, t, harness, sessionID)
	if !idle.Equal(lastSeen.Add(20*time.Minute)) || !refreshed.IdleExpiresAt.Equal(idle) || !view.IdleExpiresAt.Equal(idle) {
		t.Fatalf("refreshed idle = %s (last seen %s), session %s view %s; want a 20-minute slide", idle, lastSeen, refreshed.IdleExpiresAt, view.IdleExpiresAt)
	}
	if !stillAbsolute.Equal(absolute) || !view.AbsoluteExpiresAt.Equal(absolute) {
		t.Fatalf("absolute end moved from %s to %s (view %s); a longer lifetime must not extend an issued session", absolute, stillAbsolute, view.AbsoluteExpiresAt)
	}

	// An idle timeout longer than the absolute lifetime is issued capped.
	useLifetimes(t, 8*time.Hour, time.Hour)
	capped, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cappedSession, err := mintTestSession(ctx, harness, user, capped)
	if err != nil || !cappedSession.IdleExpiresAt.Equal(cappedSession.ExpiresAt) {
		t.Fatalf("mint with idle beyond absolute = %#v, %v; want idle capped at the absolute end", cappedSession, err)
	}
}

// A lifetime source that cannot answer refuses the session and the sign-in;
// it never falls back to a default.
func TestUnreadableLifetimesRefuseSessionsAndSignIn(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	ageBrowserSession(ctx, t, harness, sessionID, time.Minute, 0)
	previous := UseGeneralSessionLifetimes(func(context.Context, pgx.Tx) (GeneralSessionLifetimes, error) {
		return GeneralSessionLifetimes{}, errors.New("settings store down")
	})
	t.Cleanup(func() { UseGeneralSessionLifetimes(previous) })
	requireSessionRefusedWith(ctx, t, store, credentials, obs.CauseSessionLifetimeUnreadable)
	var userID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT user_id::text FROM sessions WHERE id = $1`, sessionID).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	fresh, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mintTestSession(ctx, harness, userID, fresh); err == nil {
		t.Fatal("a sign-in succeeded with unreadable lifetimes")
	}
}

// #1567 AC2: a session that ended by its own stored expiry, still presented by
// the browser, reports which bound ended it; a revoked session and unknown
// credentials report nothing.
func TestBrowserSessionReportsWhyAPresentedSessionEnded(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	for _, tc := range []struct {
		name   string
		update string
		want   SessionEndReason
	}{
		{"idle", `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 second', absolute_expires_at = clock_timestamp() + interval '1 hour' WHERE id = $1`, SessionEndedIdleTimeout},
		{"absolute", `UPDATE sessions SET idle_expires_at = now() - interval '1 second', absolute_expires_at = now() - interval '1 second' WHERE id = $1`, SessionEndedAbsoluteLifetime},
		{"revoked", `UPDATE sessions SET revoked_at = clock_timestamp(), idle_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, tc.update, sessionID); err != nil {
				t.Fatal(err)
			}
			view, err := store.GetBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
			if err != nil || view.Authenticated || view.EndReason != tc.want {
				t.Fatalf("GetBrowserSession() = %#v, %v; want anonymous with reason %q", view, err, tc.want)
			}
		})
	}
}
