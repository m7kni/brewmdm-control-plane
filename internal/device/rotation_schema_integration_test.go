package device

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestLifecycleSchemaRejectsHistoricalPublicKeyReuse(t *testing.T) {
	t.Parallel()
	harness := startRotationSchema(t)
	ctx := context.Background()

	deviceID := seedRotationSchemaEndpoint(ctx, t, harness)
	publicKey := []byte("historical-device-public-key")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at, revoked_at)
		VALUES ($1, $2, 1, $3, 'revoked', clock_timestamp(), clock_timestamp())`,
		uuid.NewString(), deviceID, publicKey); err != nil {
		t.Fatalf("seed revoked historical key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 2, $3, 'active', clock_timestamp())`,
		uuid.NewString(), deviceID, publicKey); err == nil {
		t.Fatal("historical public key fingerprint was reused")
	}
}

func TestLifecycleSchemaEnforcesOperationAndChallengeConsistency(t *testing.T) {
	t.Parallel()
	harness := startRotationSchema(t)
	ctx := context.Background()

	fixture := seedRotationSchemaOperation(ctx, t, harness)
	otherDeviceID := seedRotationSchemaEndpoint(ctx, t, harness)
	otherKeyID := seedRotationSchemaKey(ctx, t, harness, otherDeviceID, 1, []byte("other-device-key"), "active")

	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_operations (
			id, device_id, current_key_id, new_key_id, initiating_session_id,
			proposed_public_key, proposed_key_fingerprint, initiation_body_digest,
			expected_authority_version, expected_generation, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 1, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		uuid.NewString(), fixture.deviceID, otherKeyID, uuid.NewString(), fixture.sessionID,
		[]byte("proposed-key"), []byte("proposed-fingerprint"), []byte("initiation")); err == nil {
		t.Fatal("rotation operation accepted a current key from another endpoint")
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_operations (
			id, device_id, current_key_id, new_key_id, initiating_session_id,
			proposed_public_key, proposed_key_fingerprint, initiation_body_digest,
			expected_authority_version, expected_generation, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 1, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		uuid.NewString(), fixture.deviceID, fixture.currentKeyID, uuid.NewString(), uuid.NewString(),
		[]byte("proposed-key"), []byte("proposed-fingerprint"), []byte("initiation")); err == nil {
		t.Fatal("rotation operation accepted an initiating session from another endpoint")
	}

	fixture.firstChallengeID = uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_challenges (
			id, operation_id, proof_kind, challenge, challenge_digest, status, issued_at, expires_at
		) VALUES ($1, $2, 'device-key-rotation-authorize', $3, $4, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		fixture.firstChallengeID, fixture.operationID, []byte("authorization-challenge"), []byte("challenge-digest")); err != nil {
		t.Fatalf("seed authorization challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_key_rotation_operations
		SET status = 'completed', completed_at = clock_timestamp()
		WHERE id = $1`, fixture.operationID); err == nil {
		t.Fatal("completed rotation operation was accepted without its immutable completion evidence")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_challenges (
			id, operation_id, proof_kind, challenge, challenge_digest, status, issued_at, expires_at
		) VALUES ($1, $2, 'device-key-rotation-authorize', $3, $4, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		uuid.NewString(), fixture.operationID, []byte("duplicate-challenge"), []byte("duplicate-digest")); err == nil {
		t.Fatal("rotation operation accepted duplicate proof-kind challenge")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_challenges (
			id, operation_id, proof_kind, challenge, challenge_digest, status, issued_at, expires_at
		) VALUES ($1, $2, 'device-key-rotation-possession', $3, $4, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		uuid.NewString(), uuid.NewString(), []byte("orphan-challenge"), []byte("orphan-digest")); err == nil {
		t.Fatal("rotation challenge accepted an unknown operation")
	}
}

func TestLifecycleSchemaLinksReplacementSessionToLifecycleSource(t *testing.T) {
	t.Parallel()
	harness := startRotationSchema(t)
	ctx := context.Background()

	fixture := seedRotationSchemaOperation(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		uuid.NewString(), fixture.deviceID, fixture.currentKeyID, []byte("no-session-source")); err == nil {
		t.Fatal("session without an issuance source was accepted")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, authentication_challenge_id, lifecycle_operation_id,
			token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		uuid.NewString(), fixture.deviceID, fixture.currentKeyID, fixture.authenticationChallengeID, fixture.operationID, []byte("two-session-sources")); err == nil {
		t.Fatal("session with two issuance sources was accepted")
	}

	newKeyID := seedRotationSchemaKey(ctx, t, harness, fixture.deviceID, 2, []byte("replacement-device-key"), "revoked")
	replacementSessionID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, lifecycle_operation_id, token_digest, status,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		replacementSessionID, fixture.deviceID, newKeyID, fixture.operationID, []byte("replacement-session")); err != nil {
		t.Fatalf("seed lifecycle-issued replacement session: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_key_rotation_operations SET new_key_id = $2 WHERE id = $1`, fixture.operationID, newKeyID); err != nil {
		t.Fatalf("bind operation to replacement key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_key_rotation_operations
		SET status = 'completed', completed_at = clock_timestamp(), request_fingerprint = $2,
			receipt = '{}'::jsonb, replacement_session_id = $3
		WHERE id = $1`, fixture.operationID, []byte("completion-request"), replacementSessionID); err != nil {
		t.Fatalf("complete operation with lifecycle-issued replacement session: %v", err)
	}
}

func TestLifecycleSchemaEnforcesReplacementStateAndTerminalReplayRelation(t *testing.T) {
	t.Parallel()
	harness := startRotationSchema(t)
	ctx := context.Background()

	fixture := seedRotationSchemaOperation(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_key_rotation_operations SET status = 'replaced' WHERE id = $1`, fixture.operationID); err == nil {
		t.Fatal("replaced rotation operation was accepted without its replacement timestamp")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_key_rotation_operations
		SET status = 'replaced', replaced_at = clock_timestamp()
		WHERE id = $1`, fixture.operationID); err != nil {
		t.Fatalf("mark rotation operation replaced: %v", err)
	}

	challengeID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_challenges (
			id, operation_id, proof_kind, challenge, challenge_digest, status, issued_at, expires_at
		) VALUES ($1, $2, 'device-key-rotation-authorize', $3, $4, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		challengeID, fixture.operationID, []byte("replacement-challenge"), []byte("replacement-digest")); err != nil {
		t.Fatalf("seed pending rotation challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_key_rotation_challenges SET status = 'replaced' WHERE id = $1`, challengeID); err == nil {
		t.Fatal("replaced rotation challenge was accepted without its replacement timestamp")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_key_rotation_challenges
		SET status = 'replaced', replaced_at = clock_timestamp()
		WHERE id = $1`, challengeID); err != nil {
		t.Fatalf("mark rotation challenge replaced: %v", err)
	}

	locatorDigest := []byte("terminal-replay-locator")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_terminal_replays (
			locator_digest, operation_kind, operation_id, idempotency_digest, request_fingerprint,
			receipt, state, committed_at, expires_at
		) VALUES ($1, 'key-rotation', $2, $3, $4, '{}'::jsonb, 'completed', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		locatorDigest, fixture.operationID, []byte("terminal-idempotency"), []byte("terminal-request")); err != nil {
		t.Fatalf("record terminal rotation replay: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_terminal_replays (
			locator_digest, operation_kind, operation_id, idempotency_digest, request_fingerprint,
			receipt, state, committed_at, expires_at
		) VALUES ($1, 'key-rotation', $2, $3, $4, '{}'::jsonb, 'completed', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		[]byte("different-terminal-locator"), fixture.operationID, []byte("terminal-idempotency"), []byte("terminal-request")); err == nil {
		t.Fatal("terminal replay relation accepted more than one record for an operation")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_terminal_replays (
			locator_digest, operation_kind, operation_id, idempotency_digest, request_fingerprint,
			receipt, state, committed_at, expires_at
		) VALUES ($1, 'key-rotation', $2, $3, $4, '{}'::jsonb, 'completed', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		[]byte("orphan-terminal-locator"), uuid.NewString(), []byte("terminal-idempotency"), []byte("terminal-request")); err == nil {
		t.Fatal("terminal replay relation accepted an unknown operation")
	}
	second := seedRotationSchemaOperation(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_terminal_replays (
			locator_digest, operation_kind, operation_id, idempotency_digest, request_fingerprint,
			receipt, state, committed_at, expires_at
		) VALUES ($1, 'key-rotation', $2, $3, $4, '{}'::jsonb, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		[]byte("invalid-terminal-state"), second.operationID, []byte("terminal-idempotency"), []byte("terminal-request")); err == nil {
		t.Fatal("terminal replay relation accepted a non-terminal state")
	}
}

type rotationSchemaFixture struct {
	deviceID                  string
	currentKeyID              string
	sessionID                 string
	authenticationChallengeID string
	operationID               string
	firstChallengeID          string
}

// startRotationSchema returns a harness holding the device lifecycle fragment
// subset, built without the migration ledger, on its own clone of the binary's
// template.
func startRotationSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000042_device_lifecycle.sql", "000000000050_inventory.sql", "000000000060_policy.sql", "000000000061_compliance.sql", "000000000070_oidc.sql", "000000000071_magic_link.sql", "000000000072_invitations.sql", "000000000073_admission_quotas.sql", "000000000074_retention.sql", "000000000075_operations.sql", "000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql", "000000000144_endpoint_platform_prefix.sql", "000000000180_mdm_enrolments.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build lifecycle schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedRotationSchemaOperation(ctx context.Context, t *testing.T, harness *testdb.Harness) rotationSchemaFixture {
	t.Helper()
	deviceID := seedRotationSchemaEndpoint(ctx, t, harness)
	keyID := seedRotationSchemaKey(ctx, t, harness, deviceID, 1, []byte("current-device-key"), "active")
	challengeID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
			id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		challengeID, deviceID, keyID, []byte("authentication-challenge"), []byte("authentication-body")); err != nil {
		t.Fatalf("seed authentication challenge: %v", err)
	}
	sessionID := uuid.NewString()
	sessionTokenDigest := []byte("initiating-session-" + uuid.NewString())
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, authentication_challenge_id, token_digest, status,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		sessionID, deviceID, keyID, challengeID, sessionTokenDigest); err != nil {
		t.Fatalf("seed initiating session: %v", err)
	}
	operationID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_operations (
			id, device_id, current_key_id, new_key_id, initiating_session_id,
			proposed_public_key, proposed_key_fingerprint, initiation_body_digest,
			expected_authority_version, expected_generation, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, 1, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		operationID, deviceID, keyID, uuid.NewString(), sessionID,
		[]byte("proposed-key"), []byte("proposed-fingerprint"), []byte("initiation")); err != nil {
		t.Fatalf("seed rotation operation: %v", err)
	}
	return rotationSchemaFixture{deviceID: deviceID, currentKeyID: keyID, sessionID: sessionID, authenticationChallengeID: challengeID, operationID: operationID}
}

func seedRotationSchemaEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Rotation schema endpoint', 'test', 'active', $2, clock_timestamp())`, id, uuid.NewString()); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return id
}

func seedRotationSchemaKey(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string, generation int, publicKey []byte, status string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, $3, $4, $5, clock_timestamp())`, id, deviceID, generation, publicKey, status); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	return id
}
