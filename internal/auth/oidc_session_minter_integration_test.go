package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMintOIDCGeneralSessionV1RevalidatesAuthorityAndObeysCallerRollback(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	ctx := context.Background()

	activeUser := uuid.New()
	disabledUser := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH people AS (INSERT INTO users (id, state, disabled_at) VALUES
($1, 'active', NULL), ($2, 'disabled', clock_timestamp()) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM people`, activeUser, disabledUser); err != nil {
		t.Fatalf("seed OIDC session users: %v", err)
	}
	connectionID := seedOIDCSessionConnection(ctx, t, harness)
	mustExec(ctx, t, harness.ApplicationPool(), `INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'operator',true)`, activeUser)
	activeIdentity := seedOIDCSessionIdentity(ctx, t, harness, connectionID, activeUser)
	disabledIdentity := seedOIDCSessionIdentity(ctx, t, harness, connectionID, disabledUser)

	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin OIDC caller transaction: %v", err)
	}
	minted, err := MintOIDCGeneralSessionV1(ctx, tx, activeUser, activeIdentity, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("MintOIDCGeneralSessionV1() error = %v", err)
	}
	if minted.Session.UserID != activeUser.String() || minted.Session.Scope != GeneralSession || len(minted.Credentials.SessionToken) == 0 || len(minted.Credentials.CSRFToken) == 0 {
		_ = tx.Rollback(ctx)
		t.Fatalf("MintOIDCGeneralSessionV1() = %#v", minted)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback OIDC caller transaction: %v", err)
	}
	var sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id = $1`, activeUser).Scan(&sessions); err != nil {
		t.Fatalf("count rolled-back OIDC session: %v", err)
	}
	if sessions != 0 {
		t.Fatalf("rolled-back OIDC sessions = %d, want 0", sessions)
	}

	tx, err = harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin disabled-user transaction: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := MintOIDCGeneralSessionV1(ctx, tx, disabledUser, disabledIdentity, rand.Reader); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("disabled-user mint error = %v, want ErrSessionUnavailable", err)
	}
}

func TestMintOIDCGeneralSessionV1GrantsCurrentCapabilitiesWhileItsProofIsFresh(t *testing.T) {
	harness := startAuthSchema(t)
	ctx := context.Background()

	ownerID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, seedPresetSQL, ownerID, "owner"); err != nil {
		t.Fatalf("seed OIDC owner: %v", err)
	}
	connectionID := seedOIDCSessionConnection(ctx, t, harness)
	identityID := seedOIDCSessionIdentity(ctx, t, harness, connectionID, ownerID)

	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin OIDC mint transaction: %v", err)
	}
	minted, err := MintOIDCGeneralSessionV1(ctx, tx, ownerID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("MintOIDCGeneralSessionV1() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit OIDC mint transaction: %v", err)
	}

	sessionID := uuid.MustParse(minted.Session.ID)
	var recordedMethod string
	var recordedSession uuid.UUID
	var sameTime bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT summary.method, summary.session_id, summary.signed_in_at=s.created_at FROM auth_user_sign_in_summaries summary JOIN sessions s ON s.id=summary.session_id WHERE summary.user_id=$1`, ownerID).Scan(&recordedMethod, &recordedSession, &sameTime); err != nil || recordedMethod != "sso" || recordedSession != sessionID || !sameTime {
		t.Fatalf("actual sign-in summary method=%q session=%s sameTime=%v err=%v", recordedMethod, recordedSession, sameTime, err)
	}
	var boundIdentityID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT oidc_identity_id FROM sessions WHERE id = $1`, sessionID).Scan(&boundIdentityID); err != nil {
		t.Fatalf("read OIDC session freshness binding: %v", err)
	}
	if boundIdentityID != identityID {
		t.Fatalf("OIDC session identity = %s, want exact authenticated identity %s", boundIdentityID, identityID)
	}

	tx, err = harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin OIDC capability transaction: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Now().UTC()
	if err := RequireFreshSessionCapability(ctx, tx, ownerID, sessionID, now, authz.ApproveDeviceEnrollment); err != nil {
		t.Fatalf("fresh OIDC enrollment approval authority = %v", err)
	}
	for _, capability := range []authz.Capability{
		authz.BrewConfigurationRead,
		authz.CommandsRead,
		authz.EndpointUpdateRead,
		authz.CustomAttributesRead,
		authz.EndpointSecretsManage,
	} {
		if err := RequireSessionCapabilityRead(ctx, tx, ownerID, sessionID, now, capability); err != nil {
			t.Errorf("current OIDC capability %q error = %v", capability, err)
		}
	}
	stepUp := []authz.Capability{
		authz.AccessMutate,
		authz.DiagnosticsManage,
		authz.OperationsCreate,
		authz.DeviceRevoke,
		authz.PolicyActivate,
		authz.VettedCommandsManage,
	}
	for _, capability := range stepUp {
		if err := RequireFreshSessionCapability(ctx, tx, ownerID, sessionID, now, capability); err != nil {
			t.Errorf("fresh OIDC capability %q error = %v", capability, err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, sessionID, authz.FreshnessWindow.Seconds()); err != nil {
		t.Fatalf("age OIDC proof: %v", err)
	}
	for _, capability := range stepUp {
		if err := RequireFreshSessionCapability(ctx, tx, ownerID, sessionID, now, capability); !errors.Is(err, ErrSessionUnavailable) {
			t.Errorf("aged OIDC capability %q error = %v, want ErrSessionUnavailable", capability, err)
		}
	}
}

func TestMintOIDCGeneralSessionV1RefusesInactiveOrMismatchedIdentityAuthority(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		mutate func(context.Context, *testing.T, *testdb.Harness, uuid.UUID, uuid.UUID) uuid.UUID
	}{
		{
			name: "identity belongs to another user",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _, _ uuid.UUID) uuid.UUID {
				otherUser := uuid.New()
				if _, err := harness.ApplicationPool().Exec(ctx, seedPresetSQL, otherUser, "owner"); err != nil {
					t.Fatalf("seed mismatched OIDC user: %v", err)
				}
				return otherUser
			},
		},
		{
			name: "no assignment",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _, userID uuid.UUID) uuid.UUID {
				mustExec(ctx, t, harness.ApplicationPool(), `DELETE FROM access_assignments WHERE user_id=$1`, userID)
				return userID
			},
		},
		{
			name: "mixed local and directory assignments",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _, userID uuid.UUID) uuid.UUID {
				mustExec(ctx, t, harness.ApplicationPool(), `INSERT INTO access_assignments(user_id,role,limited,role_source) VALUES($1,'auditor',false,'scim')`, userID)
				return userID
			},
		},
		{
			name: "identity disabled",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, identityID, userID uuid.UUID) uuid.UUID {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identityID); err != nil {
					t.Fatalf("disable OIDC identity: %v", err)
				}
				return userID
			},
		},
		{
			name: "connection disabled",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, identityID, userID uuid.UUID) uuid.UUID {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_connections SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = (SELECT connection_id FROM oidc_identities WHERE id = $1)`, identityID); err != nil {
					t.Fatalf("disable OIDC connection: %v", err)
				}
				return userID
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startAuthSchema(t)
			ctx := context.Background()
			userID := uuid.New()
			if _, err := harness.ApplicationPool().Exec(ctx, seedPresetSQL, userID, "owner"); err != nil {
				t.Fatalf("seed OIDC Owner: %v", err)
			}
			connectionID := seedOIDCSessionConnection(ctx, t, harness)
			identityID := seedOIDCSessionIdentity(ctx, t, harness, connectionID, userID)
			mintUserID := test.mutate(ctx, t, harness, identityID, userID)

			tx, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatalf("begin OIDC refusal transaction: %v", err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := MintOIDCGeneralSessionV1(ctx, tx, mintUserID, identityID, rand.Reader); !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("MintOIDCGeneralSessionV1() error = %v, want ErrSessionUnavailable", err)
			}
		})
	}
}

// seedOIDCSessionConnection creates the active startup-bound connection, the
// only one whose sessions carry authority.
func seedOIDCSessionConnection(ctx context.Context, t *testing.T, harness *testdb.Harness) uuid.UUID {
	t.Helper()
	var connectionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest,
    authorization_endpoint, token_endpoint, jwks_uri, config_revision, config_digest, trust_digest
) VALUES (
    'https://issuer.example.test', 'client', 'secret://oidc/session-minter', 'version/1',
    'client_secret_basic', 'https://brewmdm.example.test/api/v1/auth/oidc/callback',
    'https://issuer.example.test/.well-known/openid-configuration', decode(repeat('30', 32), 'hex'),
    'https://issuer.example.test/authorize', 'https://issuer.example.test/token',
    'https://issuer.example.test/keys', 1, decode(repeat('31', 32), 'hex'), sha256('trust')
) RETURNING id`).Scan(&connectionID); err != nil {
		t.Fatalf("seed OIDC session connection: %v", err)
	}
	return connectionID
}

func seedOIDCSessionIdentity(ctx context.Context, t *testing.T, harness *testdb.Harness, connectionID, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var identityID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
VALUES ($1, 'https://issuer.example.test', $2, $3)
RETURNING id`, connectionID, "subject-"+userID.String(), userID).Scan(&identityID); err != nil {
		t.Fatalf("seed OIDC session identity: %v", err)
	}
	return identityID
}
