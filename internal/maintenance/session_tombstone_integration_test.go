package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	devicepkg "github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTransientMaintenanceDeletesEligibleSessionAndTombstonesProtectedSessions(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tokenDigest := bytes.Repeat([]byte{0x41}, 32)
	seedMaintenanceSessionAuthority(ctx, t, harness, deviceID, keyID, challengeID, sessionID, tokenDigest, true, true)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'consumed', consumed_at = clock_timestamp() WHERE id = $1`, challengeID); err != nil {
		t.Fatalf("consume expired receipt challenge: %v", err)
	}

	rotationDeviceID, rotationKeyID, rotationChallengeID, rotationSessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	rotationTokenDigest := bytes.Repeat([]byte{0x45}, 32)
	seedMaintenanceSessionAuthority(ctx, t, harness, rotationDeviceID, rotationKeyID, rotationChallengeID, rotationSessionID, rotationTokenDigest, true, false)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'consumed', consumed_at = clock_timestamp() WHERE id = $1`, rotationChallengeID); err != nil {
		t.Fatalf("consume expired rotation challenge: %v", err)
	}
	rotationID, proposedKeyID := uuid.New(), uuid.New()
	proposedKeyFingerprint := sha256.Sum256([]byte("retention-proposed-key"))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_operations (
			id, device_id, current_key_id, new_key_id, initiating_session_id,
			proposed_public_key, proposed_key_fingerprint, initiation_body_digest,
			expected_authority_version, expected_generation, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, '\x05'::bytea, $6, '\x06'::bytea, 1, 1, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		rotationID, rotationDeviceID, rotationKeyID, proposedKeyID, rotationSessionID, proposedKeyFingerprint[:]); err != nil {
		t.Fatalf("seed session rotation reference: %v", err)
	}

	entitlementDeviceID, entitlementKeyID, entitlementChallengeID, entitlementSessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	entitlementTokenDigest := bytes.Repeat([]byte{0x46}, 32)
	seedMaintenanceSessionAuthority(ctx, t, harness, entitlementDeviceID, entitlementKeyID, entitlementChallengeID, entitlementSessionID, entitlementTokenDigest, true, false)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'consumed', consumed_at = clock_timestamp() WHERE id = $1`, entitlementChallengeID); err != nil {
		t.Fatalf("consume expired entitlement challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_signing_roots (
			epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
			nonce, ciphertext, tag, state, created_at
		) SELECT 1, instance_id, decode(repeat('06', 65), 'hex'), decode(repeat('07', 32), 'hex'), 1,
			decode(repeat('08', 12), 'hex'), decode(repeat('09', 32), 'hex'), decode(repeat('0a', 16), 'hex'),
			'active', clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton;
		UPDATE policy_state SET active_signing_epoch = 1 WHERE singleton;
	`); err != nil {
		t.Fatalf("seed session policy signing authority: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_bootstrap_entitlements (
			device_id, key_id, enrollment_session_id, key_fingerprint,
			device_authority_version, expected_policy_key_epoch, canonical_origin, created_at
		) SELECT $1, $2, $3, key_fingerprint, 1, 1, 'https://example.test', clock_timestamp()
		FROM device_keys WHERE id = $2 AND device_id = $1`, entitlementDeviceID, entitlementKeyID, entitlementSessionID); err != nil {
		t.Fatalf("seed session policy entitlement reference: %v", err)
	}

	replacementDeviceID, currentKeyID, initiatingChallengeID, initiatingSessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seedMaintenanceSessionAuthority(ctx, t, harness, replacementDeviceID, currentKeyID, initiatingChallengeID, initiatingSessionID, bytes.Repeat([]byte{0x47}, 32), false, false)
	replacementRotationID, replacementKeyID, replacementSessionID := uuid.New(), uuid.New(), uuid.New()
	replacementFingerprint := sha256.Sum256([]byte("replacement-key"))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_operations (
			id, device_id, current_key_id, new_key_id, initiating_session_id,
			proposed_public_key, proposed_key_fingerprint, initiation_body_digest,
			expected_authority_version, expected_generation, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, '\x07'::bytea, $6, '\x08'::bytea, 1, 1, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		replacementRotationID, replacementDeviceID, currentKeyID, replacementKeyID, initiatingSessionID, replacementFingerprint[:]); err != nil {
		t.Fatalf("seed replacement rotation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_keys SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, currentKeyID); err != nil {
		t.Fatalf("retire current key for replacement fixture: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 2, '\x09'::bytea, 'active', clock_timestamp())`, replacementKeyID, replacementDeviceID); err != nil {
		t.Fatalf("seed replacement key: %v", err)
	}
	replacementTokenDigest := bytes.Repeat([]byte{0x48}, 32)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, lifecycle_operation_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp() - interval '2 years 1 hour', clock_timestamp() - interval '2 years 1 hour', clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years')`, replacementSessionID, replacementDeviceID, replacementKeyID, replacementRotationID, replacementTokenDigest); err != nil {
		t.Fatalf("seed replacement session: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_key_rotation_operations SET status = 'completed', completed_at = clock_timestamp(), request_fingerprint = '\x0a'::bytea, receipt = '{}'::jsonb, replacement_session_id = $2 WHERE id = $1`, replacementRotationID, replacementSessionID); err != nil {
		t.Fatalf("complete replacement rotation: %v", err)
	}

	liveDeviceID, liveKeyID := uuid.New(), uuid.New()
	liveChallengeID, liveSessionID := uuid.New(), uuid.New()
	liveTokenDigest := bytes.Repeat([]byte{0x44}, 32)
	seedMaintenanceSessionAuthority(ctx, t, harness, liveDeviceID, liveKeyID, liveChallengeID, liveSessionID, liveTokenDigest, false, true)

	task := RetentionTask{
		TaskDomain: DomainTransient,
		Service:    retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{}),
		Class:      retention.TransientAuthDeviceState,
		Policy:     transientRetentionPolicy(1000),
	}
	if err := task.Run(ctx, uuid.NewString(), 10); err != nil {
		t.Fatalf("transient retention task: %v", err)
	}

	var deletedSessions, deletedReceipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_sessions WHERE id = $1),
			(SELECT count(*) FROM device_authority_receipts WHERE session_id = $1)`, sessionID).Scan(&deletedSessions, &deletedReceipts); err != nil {
		t.Fatalf("read deleted session hierarchy: %v", err)
	}
	if deletedSessions != 0 || deletedReceipts != 0 {
		t.Fatalf("eligible stale authority sessions=%d receipts=%d, want neither", deletedSessions, deletedReceipts)
	}
	wantDigest := sha256.Sum256([]byte("brewmdm.retention.device-session.v1:" + sessionID.String()))
	assertIndependentSessionReference(ctx, t, harness, rotationSessionID, rotationTokenDigest, "rotation-initiating")
	assertIndependentSessionReference(ctx, t, harness, entitlementSessionID, entitlementTokenDigest, "policy-entitlement")
	assertIndependentSessionReference(ctx, t, harness, replacementSessionID, replacementTokenDigest, "rotation-replacement")
	var lifecycleOperationID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT lifecycle_operation_id FROM device_sessions WHERE id = $1`, replacementSessionID).Scan(&lifecycleOperationID); err != nil || lifecycleOperationID != replacementRotationID {
		t.Fatalf("replacement session lifecycle operation = %s, %v", lifecycleOperationID, err)
	}
	var liveStatus string
	var storedLiveDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status, token_digest FROM device_sessions WHERE id = $1`, liveSessionID).Scan(&liveStatus, &storedLiveDigest); err != nil {
		t.Fatalf("read live session control: %v", err)
	}
	if liveStatus != "active" || !bytes.Equal(storedLiveDigest, liveTokenDigest) {
		t.Fatalf("retention changed live session status=%q digestUnchanged=%t", liveStatus, bytes.Equal(storedLiveDigest, liveTokenDigest))
	}

	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := devicepkg.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
		return err
	})
	if !errors.Is(err, devicepkg.ErrSessionUnavailable) {
		t.Fatalf("tombstoned token authorization = %v, want unavailable", err)
	}
	err = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := devicepkg.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(wantDigest[:]))
		return err
	})
	if !errors.Is(err, devicepkg.ErrSessionUnavailable) {
		t.Fatalf("tombstone digest authorization = %v, want unavailable", err)
	}

	var affectedCount int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT affected_count FROM retention_maintenance_receipts WHERE retention_class = 'transient-auth-device-state'`).Scan(&affectedCount); err != nil {
		t.Fatalf("read transient maintenance receipt: %v", err)
	}
	if affectedCount != 9 {
		t.Fatalf("transient maintenance affected count = %d, want one receipt, one deleted session, four challenges and three tombstoned sessions", affectedCount)
	}
}

func TestRevocationTerminatesEveryLiveSessionImmediately(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	ownerTokenDigest := sha256.Sum256([]byte("revocation-owner-token"))
	ownerCSRFDigest := sha256.Sum256([]byte("revocation-owner-csrf"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, ownerSessionID, ownerID, ownerTokenDigest[:], ownerCSRFDigest[:]); err != nil {
		t.Fatalf("seed owner session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), ownerSessionID)
	deviceID, keyID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'revocation session endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, '\\x01'::bytea, 'active', clock_timestamp())`, keyID, deviceID); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	firstToken, secondToken := bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x43}, 32)
	for _, tokenDigest := range [][]byte{firstToken, secondToken} {
		challengeID, sessionID := uuid.New(), uuid.New()
		seedMaintenanceSessionAuthority(ctx, t, harness, deviceID, keyID, challengeID, sessionID, tokenDigest, false, false)
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'consumed', consumed_at = clock_timestamp() WHERE id = $1`, challengeID); err != nil {
			t.Fatalf("consume session challenge: %v", err)
		}
	}

	service := devicepkg.NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	if _, err := service.Revoke(ctx, devicepkg.OwnerRevocationRequest{
		OwnerUserID: ownerID.String(), SessionID: ownerSessionID.String(), DeviceID: deviceID.String(),
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("session-revocation-idempotency")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("session-revocation-request")),
	}); err != nil {
		t.Fatalf("revoke device authority: %v", err)
	}
	var activeSessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_sessions WHERE device_id = $1 AND status = 'active'`, deviceID).Scan(&activeSessions); err != nil {
		t.Fatalf("count active sessions after revocation: %v", err)
	}
	if activeSessions != 0 {
		t.Fatalf("revocation left %d live sessions", activeSessions)
	}
	for _, tokenDigest := range [][]byte{firstToken, secondToken} {
		err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := devicepkg.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
			return err
		})
		if !errors.Is(err, devicepkg.ErrSessionUnavailable) {
			t.Fatalf("revoked token authorization = %v, want unavailable", err)
		}
	}
}

func seedMaintenanceSessionAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, keyID, challengeID, sessionID uuid.UUID, tokenDigest []byte, expired, withReceipt bool) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1::uuid, 'tombstone session endpoint ' || $1::text, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew') ON CONFLICT (id) DO NOTHING`, deviceID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, '\\x01'::bytea, 'active', clock_timestamp()) ON CONFLICT (id) DO NOTHING`, keyID, deviceID); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	expires := "clock_timestamp() + interval '1 hour'"
	created := "clock_timestamp()"
	if expired {
		expires = "clock_timestamp() - interval '2 years'"
		created = "clock_timestamp() - interval '2 years 1 hour'"
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at) VALUES ($1, $2, $3, '\\x02'::bytea, '\\x03'::bytea, 'device-session', 'pending', `+created+`, `+expires+`)`, challengeID, deviceID, keyID); err != nil {
		t.Fatalf("seed authentication challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', `+created+`, `+created+`, `+expires+`, `+expires+`)`, sessionID, deviceID, keyID, challengeID, tokenDigest); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	if withReceipt {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authority_receipts (idempotency_digest, operation, device_id, key_id, session_id, request_fingerprint, receipt, created_at) VALUES ($1, 'device-session', $2, $3, $4, $5, '{}'::jsonb, clock_timestamp())`, uuid.New(), deviceID, keyID, sessionID, uuid.New()); err != nil {
			t.Fatalf("seed authority receipt: %v", err)
		}
	}
}

func assertIndependentSessionReference(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID uuid.UUID, originalDigest []byte, referenceKind string) {
	t.Helper()
	var query string
	switch referenceKind {
	case "rotation-initiating":
		query = `SELECT session.status, session.token_digest, reference.initiating_session_id FROM device_sessions AS session JOIN device_key_rotation_operations AS reference ON reference.initiating_session_id = session.id WHERE session.id = $1`
	case "policy-entitlement":
		query = `SELECT session.status, session.token_digest, reference.enrollment_session_id FROM device_sessions AS session JOIN policy_bootstrap_entitlements AS reference ON reference.enrollment_session_id = session.id WHERE session.id = $1`
	case "rotation-replacement":
		query = `SELECT session.status, session.token_digest, reference.replacement_session_id FROM device_sessions AS session JOIN device_key_rotation_operations AS reference ON reference.replacement_session_id = session.id WHERE session.id = $1`
	default:
		t.Fatalf("unknown session reference fixture %q", referenceKind)
	}
	var status string
	var digest []byte
	var referencedSessionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, query, sessionID).Scan(&status, &digest, &referencedSessionID); err != nil {
		t.Fatalf("read independent %s session reference: %v", referenceKind, err)
	}
	wantDigest := sha256.Sum256([]byte("brewmdm.retention.device-session.v1:" + sessionID.String()))
	if status != "expired" || bytes.Equal(digest, originalDigest) || !bytes.Equal(digest, wantDigest[:]) || referencedSessionID != sessionID {
		t.Fatalf("independent %s status=%q exactDigest=%t reference=%s", referenceKind, status, bytes.Equal(digest, wantDigest[:]), referencedSessionID)
	}
}
