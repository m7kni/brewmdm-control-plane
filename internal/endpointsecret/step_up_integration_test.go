package endpointsecret

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// #1550: endpoint secret writes are secret material and need the step-up. A
// stale sign-in proof is refused and marked step-up-required, so the console
// asks the identity provider again in place; once this session's proof has
// moved to now (what auth.RecordIdentityProviderStepUpTx does, proved in
// internal/auth) the same write is authorised.
func TestEndpointSecretWriteNeedsAnInPlaceStepUp(t *testing.T) {
	t.Parallel()
	harness := startEndpointSecretSchema(t)
	ctx := context.Background()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, 'general', $3, $4, clock_timestamp() - interval '30 minutes', clock_timestamp() - interval '30 minutes', clock_timestamp(), clock_timestamp() + interval '20 minutes', clock_timestamp() + interval '8 hours')`,
		sessionID, userID, digest("token:"+sessionID.String()), digest("csrf:"+sessionID.String())); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	session := auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession}
	authorize := func(ctx context.Context) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		return PostgresSessionAuthorizer{}.AuthorizeFreshEndpointSecrets(ctx, tx, session)
	}
	signal := auth.WithStepUpSignal(ctx)
	if err := authorize(signal); !errors.Is(err, ErrForbidden) {
		t.Fatalf("secret write 30 minutes after sign-in = %v, want forbidden", err)
	}
	if !auth.StepUpRequired(signal) {
		t.Fatal("secret write refusal was not marked step-up-required")
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() WHERE id = $1`, sessionID); err != nil {
		t.Fatal(err)
	}
	if err := authorize(auth.WithStepUpSignal(ctx)); err != nil {
		t.Fatalf("secret write after the in-place step-up = %v, want authorised", err)
	}
}
func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
