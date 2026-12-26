package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSessionAuthorizationSlidesIdleExpiryButNeverPastAbsoluteExpiry(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	userID := seedOwner(ctx, t, harness)
	credentials, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatalf("session credentials: %v", err)
	}
	session, err := mintTestSession(ctx, harness, userID, credentials)
	if err != nil {
		t.Fatalf("mint session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), session.ID)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET absolute_expires_at = clock_timestamp() + interval '1 minute', idle_expires_at = clock_timestamp() + interval '1 second' WHERE id = $1`, session.ID); err != nil {
		t.Fatalf("shorten session expiry: %v", err)
	}
	authorized, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
	if err != nil {
		t.Fatalf("AuthorizeSession: %v", err)
	}
	var idle, absolute, lastSeen time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT idle_expires_at, absolute_expires_at, last_seen_at FROM sessions WHERE id = $1`, session.ID).Scan(&idle, &absolute, &lastSeen); err != nil {
		t.Fatalf("read session expiry: %v", err)
	}
	if !idle.Equal(absolute) {
		t.Fatalf("sliding idle expiry = %v, want absolute cap %v", idle, absolute)
	}
	if !authorized.IdleExpiresAt.Equal(idle) || !authorized.ExpiresAt.Equal(absolute) || authorized.IdleRemaining != idle.Sub(lastSeen) {
		t.Fatalf("authorized session expiry = %#v, database idle/absolute = %v/%v", authorized, idle, absolute)
	}
}

func TestCancelledBlockedSessionAuthorizationDoesNotRefuseUncancelledSuccessor(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '1 hour' WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("extend session idle expiry: %v", err)
	}

	holder, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin session lock holder: %v", err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM sessions WHERE id = $1 FOR UPDATE`, sessionID); err != nil {
		t.Fatalf("hold session update lock: %v", err)
	}

	authority := NewStore(harness.ApplicationPool())
	loggedCtx, collectedCauses := captureSessionCauses(t)
	obsoleteCtx, cancelObsolete := context.WithCancel(loggedCtx)
	obsoleteResult := make(chan error, 1)
	go func() {
		_, err := authority.AuthorizeSession(obsoleteCtx, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
		obsoleteResult <- err
	}()
	waitForBlockedSessionAuthorization(t, harness)
	cancelObsolete()
	if err := <-obsoleteResult; !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("cancelled obsolete authorization error = %v, want ErrSessionUnavailable", err)
	}
	causes, _ := collectedCauses()
	if got := onlySessionCause(t, causes); got != obs.CauseSessionLookupFailed {
		t.Fatalf("cancelled obsolete authorization cause = %q, want %q", got, obs.CauseSessionLookupFailed)
	}

	successorResult := make(chan error, 1)
	go func() {
		_, err := authority.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
		successorResult <- err
	}()
	waitForBlockedSessionAuthorization(t, harness)
	if err := holder.Commit(ctx); err != nil {
		t.Fatalf("release session update lock: %v", err)
	}
	if err := <-successorResult; err != nil {
		t.Fatalf("uncancelled successor authorization error = %v", err)
	}

	preCancelledLoggedCtx, preCancelledCauses := captureSessionCauses(t)
	preCancelledCtx, cancelBeforeStart := context.WithCancel(preCancelledLoggedCtx)
	cancelBeforeStart()
	if _, err := authority.AuthorizeSession(preCancelledCtx, credentials.SessionToken, credentials.CSRFToken, GeneralSession); err == nil {
		t.Fatal("pre-cancelled obsolete authorization returned no error")
	}
	causes, _ = preCancelledCauses()
	if got := onlySessionCause(t, causes); got != obs.CauseSessionUnclassifiedRefusal {
		t.Fatalf("pre-cancelled obsolete authorization cause = %q, want %q", got, obs.CauseSessionUnclassifiedRefusal)
	}
}

func waitForBlockedSessionAuthorization(t *testing.T, harness *testdb.Harness) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		err := harness.AdminPool().QueryRow(context.Background(), `SELECT EXISTS (
			SELECT 1
			FROM pg_stat_activity
			WHERE datname = current_database() AND usename = 'brewmdm_app'
			  AND wait_event_type = 'Lock'
			  AND query LIKE '%FROM sessions AS session%'
		)`).Scan(&blocked)
		if err != nil {
			t.Fatalf("inspect blocked session authorization: %v", err)
		}
		if blocked {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("session authorization did not wait on the held update lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Nothing mints a recovery session, and a stored one carries nothing. The table
// still allows the word, but not with a provider sign-in, so no stored row can
// lack only the general scope: the refusals below rest on both.
func TestStoredRecoverySessionAuthorizesNoScope(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()
	store := NewStore(harness.ApplicationPool())
	userID := seedOwner(ctx, t, harness)
	recovery := authz.SessionScope("recovery")
	if _, err := NewSessionCredentials(recovery, rand.Reader); err == nil {
		t.Fatal("NewSessionCredentials(recovery) issued credentials")
	}
	credentials, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatalf("NewSessionCredentials() error = %v", err)
	}
	tokenDigest := secretDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		VALUES($1,'recovery',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed recovery session: %v", err)
	}
	var refused *pgconn.PgError
	if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE sessions SET oidc_identity_id=$2 WHERE user_id=$1", userID, testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), userID)); !errors.As(err, &refused) || refused.Code != "23514" {
		t.Fatalf("signing in a recovery session = %v, want a check violation", err)
	}
	for _, scope := range []authz.SessionScope{GeneralSession, recovery} {
		if _, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, scope); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("AuthorizeSession(%s) error = %v, want unavailable", scope, err)
		}
	}
}

// startAuthSchema returns a harness holding the current schema on its own clone
// of the binary's template. Provider authority reads the startup binding, which
// a schema built from the auth fragments alone does not have.
func startAuthSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return startSSOSessionSchema(t)
}

const seedPresetSQL = `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`

func storedAssignmentID(t *testing.T, h *testdb.Harness, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT id FROM access_assignments WHERE user_id=$1`, userID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if id == uuid.Nil || id == userID {
		t.Fatal("fixture requires an independent assignment ID")
	}
	return id
}

// seedOwner creates an active Owner with no way to sign in.
func seedOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	var userID string
	if err := harness.ApplicationPool().QueryRow(ctx, seedPresetSQL+` RETURNING user_id`, uuid.New(), "owner").Scan(&userID); err != nil {
		t.Fatalf("create Owner: %v", err)
	}
	return userID
}

// mintTestSession issues a session as the provider sign-in does, before the
// sign-in names the identity that proved it.
func mintTestSession(ctx context.Context, harness *testdb.Harness, userID string, credentials SessionCredentials) (session Session, err error) {
	tokenDigest := secretDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	err = storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		session, err = mintSessionTx(ctx, tx, userID, tokenDigest, csrfDigest, now)
		return err
	})
	return session, err
}
