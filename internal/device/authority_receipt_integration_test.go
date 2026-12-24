package device

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSessionIssuingAuthorityReceiptsRequireSessionIdentity(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
		  id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
		  public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'receipt-constraint', 'test', 'system-keychain-root-helper/v1', 'approved', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, deviceID, keyID, []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint")); err != nil {
		t.Fatalf("seed approved enrollment claim: %v", err)
	}

	tests := []struct {
		name      string
		operation string
		claimID   any
	}{
		{name: "claim consumption", operation: "claim-consumption", claimID: claimID},
		{name: "device session", operation: "device-session"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO device_authority_receipts (
				  idempotency_digest, operation, claim_id, device_id, key_id,
				  request_fingerprint, receipt, created_at
				) VALUES ($1, $2, $3, $4, $5, $6, '{}'::jsonb, clock_timestamp())`,
				[]byte(test.name), test.operation, test.claimID, deviceID, keyID, []byte("request"))
			if err == nil {
				t.Fatal("authority receipt without a session identity was accepted")
			}
		})
	}
}

func TestAuthorityReceiptPolicyEpochMatchesOperation(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	sessionID := seedAuthoritySession(ctx, t, harness, deviceID, keyID)
	claimID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
		  id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
		  public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, proposed_device_authority_version,
		  status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'receipt-policy-epoch', 'test', 'system-keychain-root-helper/v1', 1, 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, deviceID, keyID, []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint")); err != nil {
		t.Fatalf("seed consumed enrollment claim: %v", err)
	}

	tests := []struct {
		name      string
		operation string
		claimID   any
		authority any
		epoch     any
	}{
		{name: "claim consumption without epoch", operation: "claim-consumption", claimID: claimID, authority: int64(1)},
		{name: "device session with epoch", operation: "device-session", epoch: int64(1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO device_authority_receipts (
				  idempotency_digest, operation, claim_id, device_id, key_id, session_id,
				  device_authority_version, expected_policy_key_epoch,
				  request_fingerprint, receipt, created_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '{}'::jsonb, clock_timestamp())`,
				[]byte(test.name), test.operation, test.claimID, deviceID, keyID, sessionID,
				test.authority, test.epoch, []byte("request"))
			if err == nil {
				t.Fatal("authority receipt with an operation-mismatched policy epoch was accepted")
			}
		})
	}
}

func TestAuthorityReceiptsBindSessionAndClaimHierarchy(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	firstDeviceID, firstKeyID := seedManagedDevice(ctx, t, harness)
	secondDeviceID, secondKeyID := seedManagedDevice(ctx, t, harness)
	firstSessionID := seedAuthoritySession(ctx, t, harness, firstDeviceID, firstKeyID)
	secondSessionID := seedAuthoritySession(ctx, t, harness, secondDeviceID, secondKeyID)
	claimID, claimDeviceID, claimKeyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
		  id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
		  public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'receipt-hierarchy', 'test', 'system-keychain-root-helper/v1', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, claimDeviceID, claimKeyID, []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint")); err != nil {
		t.Fatalf("seed consumed enrollment claim: %v", err)
	}

	tests := []struct {
		name      string
		operation string
		claimID   any
		deviceID  string
		keyID     string
		sessionID string
	}{
		{name: "nonexistent session", operation: "device-session", deviceID: firstDeviceID, keyID: firstKeyID, sessionID: uuid.NewString()},
		{name: "cross device session", operation: "device-session", deviceID: firstDeviceID, keyID: firstKeyID, sessionID: secondSessionID},
		{name: "cross claim hierarchy", operation: "claim-consumption", claimID: claimID, deviceID: firstDeviceID, keyID: firstKeyID, sessionID: firstSessionID},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO device_authority_receipts (
				  idempotency_digest, operation, claim_id, device_id, key_id, session_id,
				  request_fingerprint, receipt, created_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, '{}'::jsonb, clock_timestamp())`,
				[]byte(test.name), test.operation, test.claimID, test.deviceID, test.keyID, test.sessionID, []byte("request"))
			if err == nil {
				t.Fatal("cross-hierarchy authority receipt was accepted")
			}
		})
	}
}

func seedAuthoritySession(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, keyID string) string {
	t.Helper()
	challengeID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
		  id, device_id, key_id, challenge_digest, body_digest, purpose, status,
		  issued_at, expires_at, consumed_at
		) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`,
		challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatalf("seed authority challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
		  id, device_id, key_id, authentication_challenge_id, token_digest, status,
		  created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`,
		sessionID, deviceID, keyID, challengeID, []byte(sessionID)); err != nil {
		t.Fatalf("seed authority session: %v", err)
	}
	return sessionID
}
