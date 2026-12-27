package mdmreadsuite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedOwnerEnrollmentSession signs in a new user and returns the identity that
// proved the session.
func seedOwnerEnrollmentSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (auth.Session, uuid.UUID) {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	tokenDigest, csrfDigest := sha256.Sum256([]byte("owner-enrollment-token-"+sessionID)), sha256.Sum256([]byte("owner-enrollment-csrf-"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed owner enrollment user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed owner enrollment session: %v", err)
	}
	identityID := testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}, identityID
}

func seedOwnerEnrollmentOIDCSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (auth.Session, uuid.UUID, uuid.UUID) {
	t.Helper()
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed OIDC enrollment user: %v", err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), userID)
	var connectionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT connection_id FROM oidc_identities WHERE id = $1`, identityID).Scan(&connectionID); err != nil {
		t.Fatalf("read OIDC enrollment connection: %v", err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin OIDC enrollment session mint: %v", err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mint OIDC enrollment session: %v", err)
	}
	clear(minted.Credentials.SessionToken)
	clear(minted.Credentials.CSRFToken)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit OIDC enrollment session: %v", err)
	}
	return minted.Session, identityID, connectionID
}
