package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestBrowserSessionReturnsAnonymousForUnknownCredentials(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())

	view, err := store.GetBrowserSession(
		ctx,
		bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
		bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)),
	)
	if err != nil {
		t.Fatalf("GetBrowserSession() error = %v", err)
	}
	if view.Authenticated {
		t.Fatalf("GetBrowserSession() = %#v, want anonymous", view)
	}
}

func TestRefreshBrowserSessionExtendsIdleExpiryWithoutChangingFreshAuthority(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, identityID, freshAt, idleBefore, absoluteExpiry := seedBrowserSession(ctx, t, harness)

	session, view, err := store.RefreshBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil {
		t.Fatalf("RefreshBrowserSession() error = %v", err)
	}
	if !view.Authenticated || session.ID != sessionID.String() || !session.FreshAt.Equal(freshAt) || !view.AbsoluteExpiresAt.Equal(absoluteExpiry) {
		t.Fatalf("RefreshBrowserSession() session=%#v view=%#v", session, view)
	}
	if !view.IdleExpiresAt.After(idleBefore) || session.IdleRemaining <= 0 {
		t.Fatalf("refreshed idle expiry = %s remaining=%s, want after %s", view.IdleExpiresAt, session.IdleRemaining, idleBefore)
	}

	var storedFreshAt, storedIdle, lastSeen time.Time
	var storedIdentity uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT fresh_at, oidc_identity_id, idle_expires_at, last_seen_at
FROM sessions WHERE id = $1`, sessionID).Scan(&storedFreshAt, &storedIdentity, &storedIdle, &lastSeen); err != nil {
		t.Fatalf("read refreshed session: %v", err)
	}
	if !view.IdleExpiresAt.Equal(storedIdle) || !session.IdleExpiresAt.Equal(storedIdle) || session.IdleRemaining != storedIdle.Sub(lastSeen) {
		t.Fatalf("idle expiry view=%s session=%s remaining=%s, stored expiry=%s last seen=%s",
			view.IdleExpiresAt, session.IdleExpiresAt, session.IdleRemaining, storedIdle, lastSeen)
	}
	if !storedFreshAt.UTC().Equal(freshAt) || storedIdentity != identityID {
		t.Fatalf("refreshed authority freshAt=%s identity=%s, want %s %s", storedFreshAt, storedIdentity, freshAt, identityID)
	}
}

func TestLogoutBrowserSessionRevokesExactSessionAndReplaysSafely(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)

	if err := store.LogoutBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken); err != nil {
		t.Fatalf("LogoutBrowserSession() error = %v", err)
	}
	if err := store.LogoutBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken); err != nil {
		t.Fatalf("LogoutBrowserSession() replay error = %v", err)
	}
	view, err := store.GetBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil {
		t.Fatalf("GetBrowserSession() after logout error = %v", err)
	}
	if view.Authenticated {
		t.Fatalf("GetBrowserSession() after logout = %#v, want anonymous", view)
	}
	var revokedAt *time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT revoked_at FROM sessions WHERE id = $1`, sessionID).Scan(&revokedAt); err != nil {
		t.Fatalf("read logged-out session: %v", err)
	}
	if revokedAt == nil {
		t.Fatal("logged-out session remains active")
	}
}

// seedBrowserSession signs a new Owner in through the provider. Its proof is
// halfway through the step-up window and its idle expiry is a minute away.
// A lifetime setting that cannot be read says nothing about the session, so a
// refresh must not report it as gone.
func TestRefreshBrowserSessionWithUnreadableLifetimesIsNotARefusal(t *testing.T) {
	ctx := t.Context()
	harness := startAuthSchema(t)
	credentials, _, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	store := NewStore(harness.ApplicationPool())
	broken := withGeneralSessionLifetimeSource(ctx, func(context.Context, pgx.Tx) (GeneralSessionLifetimes, error) {
		return GeneralSessionLifetimes{}, errors.New("settings unreadable")
	})
	_, _, err := store.RefreshBrowserSession(broken, credentials.SessionToken, credentials.CSRFToken)
	if !errors.Is(err, ErrSessionLifetimesUnavailable) || errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("RefreshBrowserSession() error = %v", err)
	}
}

func seedBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness) (credentials SessionCredentials, sessionID, identityID uuid.UUID, freshAt, idleExpiry, absoluteExpiry time.Time) {
	t.Helper()
	user := uuid.MustParse(seedOwner(ctx, t, harness))
	identityID = testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), user)
	credentials, sessionID, freshAt, idleExpiry, absoluteExpiry = insertBrowserSession(ctx, t, harness, user, &identityID)
	return credentials, sessionID, identityID, freshAt, idleExpiry, absoluteExpiry
}

// seedUnprovedBrowserSession is seedBrowserSession for an Owner whose session no
// provider identity proved, as a retired local sign-in left it.
func seedUnprovedBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness) (SessionCredentials, uuid.UUID) {
	t.Helper()
	user := uuid.MustParse(seedOwner(ctx, t, harness))
	credentials, sessionID, _, _, _ := insertBrowserSession(ctx, t, harness, user, nil)
	return credentials, sessionID
}

func insertBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness, userID uuid.UUID, identityID *uuid.UUID) (credentials SessionCredentials, sessionID uuid.UUID, freshAt, idleExpiry, absoluteExpiry time.Time) {
	t.Helper()
	credentials, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatalf("NewSessionCredentials() error = %v", err)
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatalf("read PostgreSQL time: %v", err)
	}
	now = now.UTC()
	freshAt = now.Add(-browserAuthority().FreshAuthenticationLifetime / 2)
	idleExpiry = now.Add(time.Minute)
	absoluteExpiry = now.Add(browserAuthority().GeneralSessionAbsoluteLifetime)
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO sessions (user_id, scope, oidc_identity_id, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, 'general', $2, $3, $4, $5, $6, $6, $7, $8) RETURNING id`, userID, identityID, tokenDigest[:], csrfDigest[:], freshAt, now, idleExpiry, absoluteExpiry).Scan(&sessionID); err != nil {
		t.Fatalf("insert browser session: %v", err)
	}
	return credentials, sessionID, freshAt, idleExpiry, absoluteExpiry
}
