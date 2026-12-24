package testdb

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Executor runs one statement. A pool, a connection and a transaction all do.
type Executor interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Querier is an Executor that also reads one row.
type Querier interface {
	Executor
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SignIn gives an existing session the authority of a real sign-in: it names the
// identity EnsureIdentity gives the session's user, which it returns. The fixture
// keeps its own user and session rows, so tokens, expiry and proof age stay its
// choice. A session left without this call carries no authority.
func SignIn[ID string | uuid.UUID](ctx context.Context, t testing.TB, db Querier, sessionID ID) uuid.UUID {
	t.Helper()
	var user uuid.UUID
	if err := db.QueryRow(ctx, `SELECT user_id FROM sessions WHERE id = $1::uuid`, sessionID).Scan(&user); err != nil {
		t.Fatalf("read the session to sign in: %v", err)
	}
	identity := EnsureIdentity(ctx, t, db, user)
	if _, err := db.Exec(ctx, `UPDATE sessions SET oidc_identity_id = $2 WHERE id = $1::uuid`, sessionID, identity); err != nil {
		t.Fatalf("sign in the session: %v", err)
	}
	return identity
}

// EnsureIdentity returns the user's active identity on the active startup-bound
// connection and seeds one for a user who has none. A person who acts without a
// session, such as the Owner behind an agent credential or a schedule, needs one.
func EnsureIdentity[ID string | uuid.UUID](ctx context.Context, t testing.TB, db Querier, userID ID) uuid.UUID {
	t.Helper()
	var identity uuid.UUID
	err := db.QueryRow(ctx, `
SELECT identity.id
FROM oidc_identities AS identity
JOIN oidc_connections AS connection ON connection.id = identity.connection_id AND connection.issuer = identity.issuer
WHERE identity.user_id = $1::uuid AND identity.state = 'active'
  AND connection.state = 'active' AND connection.trust_digest IS NOT NULL`, userID).Scan(&identity)
	if err == nil {
		return identity
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("read startup-bound identity: %v", err)
	}
	identity = uuid.New()
	SeedStartupBoundIdentity(ctx, t, db, identity.String(), fmt.Sprint(userID))
	return identity
}

// SeedStartupBoundIdentity gives an existing user the identity identityID on the
// active startup-bound connection, which it creates for the first user that
// needs one. Name that identity in sessions.oidc_identity_id and the session
// carries the authority a real sign-in does. The schema must include the
// startup binding (fragment 1180).
func SeedStartupBoundIdentity[ID string | uuid.UUID](ctx context.Context, t testing.TB, db Executor, identityID, userID ID) {
	t.Helper()
	digest := sha256.Sum256([]byte("testdb startup binding"))
	if _, err := db.Exec(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest,
    authorization_endpoint, token_endpoint, jwks_uri, config_revision, config_digest, trust_digest
) VALUES (
    'https://issuer.testdb.invalid', 'testdb-client', 'secret://oidc/testdb', 'version/1',
    'client_secret_basic', 'https://console.testdb.invalid/api/v1/auth/oidc/callback',
    'https://issuer.testdb.invalid/.well-known/openid-configuration', $1,
    'https://issuer.testdb.invalid/authorize', 'https://issuer.testdb.invalid/token',
    'https://issuer.testdb.invalid/keys', 1, $1, $1
) ON CONFLICT DO NOTHING`, digest[:]); err != nil {
		t.Fatalf("seed startup-bound connection: %v", err)
	}
	seeded, err := db.Exec(ctx, `
INSERT INTO oidc_identities (id, connection_id, issuer, subject, user_id)
SELECT $1::uuid, connection.id, connection.issuer, 'subject-' || $2::uuid::text, $2::uuid
FROM oidc_connections AS connection
WHERE connection.state = 'active' AND connection.trust_digest IS NOT NULL`, identityID, userID)
	if err != nil {
		t.Fatalf("seed startup-bound identity: %v", err)
	}
	if seeded.RowsAffected() != 1 {
		t.Fatal("seed startup-bound identity: the active connection has no trust digest, so it is not startup-bound")
	}
}
