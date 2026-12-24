package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func readSessionActivity(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID uuid.UUID) (time.Time, time.Time) {
	t.Helper()
	var idle, lastSeen time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT idle_expires_at, last_seen_at FROM sessions WHERE id = $1`, sessionID).Scan(&idle, &lastSeen); err != nil {
		t.Fatalf("read session activity: %v", err)
	}
	return idle, lastSeen
}

func TestBackgroundOwnerReadDoesNotSlideIdleExpiry(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '1 minute' WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("set idle expiry: %v", err)
	}
	storedIdle, storedLastSeen := readSessionActivity(ctx, t, harness, sessionID)

	background := WithoutSessionRenewal(ctx)
	for attempt := range 2 {
		session, err := store.AuthorizeSession(background, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
		if err != nil {
			t.Fatalf("flagged AuthorizeSession %d: %v", attempt, err)
		}
		if !session.IdleExpiresAt.Equal(storedIdle) {
			t.Fatalf("flagged session idle expiry = %v, want stored %v", session.IdleExpiresAt, storedIdle)
		}
		if session.IdleRemaining <= 0 || session.IdleRemaining > time.Minute {
			t.Fatalf("flagged session idle remaining = %v, want the stored remainder", session.IdleRemaining)
		}
		idle, lastSeen := readSessionActivity(ctx, t, harness, sessionID)
		if !idle.Equal(storedIdle) || !lastSeen.Equal(storedLastSeen) {
			t.Fatalf("flagged authorization moved idle/last seen to %v/%v, want %v/%v", idle, lastSeen, storedIdle, storedLastSeen)
		}
	}

	if _, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession); err != nil {
		t.Fatalf("unflagged AuthorizeSession: %v", err)
	}
	if idle, _ := readSessionActivity(ctx, t, harness, sessionID); !idle.After(storedIdle) {
		t.Fatalf("unflagged authorization left idle expiry at %v, want it after %v", idle, storedIdle)
	}
}

func TestBackgroundReadIsRefusedLikeAnOrdinaryRead(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	for name, invalidate := range map[string]string{
		"idle expired":     `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`,
		"absolute expired": `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 second', absolute_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`,
		"revoked":          `UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '1 minute', revoked_at = clock_timestamp() WHERE id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, invalidate, sessionID); err != nil {
				t.Fatalf("invalidate session: %v", err)
			}
			_, unflagged := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
			_, flagged := store.AuthorizeSession(WithoutSessionRenewal(ctx), credentials.SessionToken, credentials.CSRFToken, GeneralSession)
			if !errors.Is(unflagged, ErrSessionUnavailable) || !errors.Is(flagged, ErrSessionUnavailable) {
				t.Fatalf("unflagged/flagged errors = %v/%v, want ErrSessionUnavailable from both", unflagged, flagged)
			}
		})
	}
}
