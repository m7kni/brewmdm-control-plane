package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestBootstrapIssuesOneEnrollmentBoundProtocolDocumentAndReturnsByteIdenticalRetry(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	const agentOrigin = "https://devices.example.test"
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET agent_origin=$1 WHERE singleton`, agentOrigin); err != nil {
		t.Fatal(err)
	}
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	var beforeLastSeen, databaseBefore time.Time
	var beforeIdle pgtype.Timestamptz
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at, idle_expires_at, clock_timestamp() FROM device_sessions WHERE id=$1`, device.sessionID).Scan(&beforeLastSeen, &beforeIdle, &databaseBefore); err != nil {
		t.Fatal(err)
	}

	first, err := service.Bootstrap(ctx, device.tokenDigest)
	if err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	replayed, err := service.Bootstrap(ctx, device.tokenDigest)
	if err != nil {
		t.Fatalf("Bootstrap() retry error = %v", err)
	}
	if !bytes.Equal(first, replayed) {
		t.Fatal("Bootstrap() retry changed authenticated bytes")
	}
	decoded, err := protocol.DecodePolicyTrustBootstrapTransportV2(first)
	if err != nil {
		t.Fatalf("decode bootstrap: %v", err)
	}
	verified, err := protocol.VerifyPolicyTrustBootstrapSignatureV2(decoded)
	if err != nil || !verified {
		t.Fatalf("bootstrap signature verified=%t error=%v", verified, err)
	}

	var instanceID, origin string
	var authorityVersion, expectedPolicyKeyEpoch int64
	var keyFingerprint, publicKey, storedTransport, storedDigest []byte
	var issuedAt, afterLastSeen, databaseAfter time.Time
	var afterIdle pgtype.Timestamptz
	if err := harness.ApplicationPool().QueryRow(ctx, `
			SELECT instance.instance_id::text, entitlement.canonical_origin, endpoint.authority_version, entitlement.expected_policy_key_epoch,
		       key_record.key_fingerprint, root.public_key, entitlement.bootstrap_transport,
		       entitlement.bootstrap_digest, entitlement.issued_at,
		       session.last_seen_at, session.idle_expires_at, clock_timestamp()
		FROM policy_bootstrap_entitlements AS entitlement
		JOIN brewmdm_instance_identity AS instance ON instance.singleton
		JOIN managed_endpoints AS endpoint ON endpoint.id=entitlement.device_id
		JOIN device_keys AS key_record ON key_record.device_id=entitlement.device_id AND key_record.id=entitlement.key_id
		JOIN device_sessions AS session ON session.id=entitlement.enrollment_session_id
		JOIN policy_signing_roots AS root ON root.epoch=entitlement.policy_epoch
		WHERE entitlement.device_id=$1`, device.deviceID).Scan(
		&instanceID, &origin, &authorityVersion, &expectedPolicyKeyEpoch, &keyFingerprint, &publicKey, &storedTransport,
		&storedDigest, &issuedAt, &afterLastSeen, &afterIdle, &databaseAfter,
	); err != nil {
		t.Fatalf("read bootstrap state: %v", err)
	}
	if origin != agentOrigin {
		t.Fatalf("entitlement names %q, want agent origin %q", origin, agentOrigin)
	}
	transportDigest := sha256.Sum256(first)
	if !bytes.Equal(first, storedTransport) || !bytes.Equal(transportDigest[:], storedDigest) {
		t.Fatal("stored bootstrap transport or digest differs")
	}
	if authorityVersion <= 0 {
		t.Fatalf("stored bootstrap authority version = %d", authorityVersion)
	}
	if decoded.DeviceAuthorityVersion > math.MaxInt64 || int64(decoded.DeviceAuthorityVersion) != authorityVersion || decoded.PolicyKeyEpoch > math.MaxInt64 || int64(decoded.PolicyKeyEpoch) != expectedPolicyKeyEpoch || decoded.InstanceID != instanceID || decoded.DeviceID != device.deviceID || decoded.DeviceKeyFingerprint != base64.RawURLEncoding.EncodeToString(keyFingerprint) || decoded.CanonicalOrigin != origin || decoded.PolicyRootPublicKey != base64.RawURLEncoding.EncodeToString(publicKey) {
		t.Fatalf("bootstrap authority binding = %#v", decoded)
	}
	assertPolicyTimeBetween(t, issuedAt, databaseBefore, databaseAfter)
	if !afterLastSeen.Equal(beforeLastSeen) || afterIdle != beforeIdle {
		t.Fatal("bootstrap extended device-session authority")
	}
	var auditRows, outboxRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), (SELECT count(*) FROM outbox_events) FROM audit_events`).Scan(&auditRows, &outboxRows); err != nil {
		t.Fatal(err)
	}
	if auditRows != 0 || outboxRows != 0 {
		t.Fatalf("bootstrap invented audit=%d outbox=%d", auditRows, outboxRows)
	}
}

func TestBootstrapRejectsOrdinaryRemintedSessionAndCorruptStoredIssuance(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	ordinaryToken := seedRemintedPolicySession(ctx, t, harness, device)
	if _, err := service.Bootstrap(ctx, ordinaryToken); !errors.Is(err, ErrPolicyUnauthorized) {
		t.Fatalf("ordinary session Bootstrap() = %v, want unauthorized", err)
	}
	first, err := service.Bootstrap(ctx, device.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an entitlement and issued document retained on an instance
	// whose first split serving start selected a different API origin.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET agent_origin='https://devices.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Bootstrap(ctx, device.tokenDigest); !errors.Is(err, ErrPolicyUnauthorized) {
		t.Fatalf("Bootstrap() for another agent origin = %v, want unauthorized", err)
	}
	var storedOrigin string
	var storedTransport, storedDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT canonical_origin, bootstrap_transport, bootstrap_digest FROM policy_bootstrap_entitlements WHERE device_id=$1`, device.deviceID).Scan(&storedOrigin, &storedTransport, &storedDigest); err != nil {
		t.Fatal(err)
	}
	firstDigest := sha256.Sum256(first)
	if storedOrigin != "https://control.example.test" || !bytes.Equal(storedTransport, first) || !bytes.Equal(storedDigest, firstDigest[:]) {
		t.Fatal("refused bootstrap rewrote the retained entitlement")
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET agent_origin=public_origin WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	corrupted := append([]byte(nil), first...)
	corrupted[len(corrupted)-1] ^= 1
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_bootstrap_entitlements SET bootstrap_transport=$2 WHERE device_id=$1`, device.deviceID, corrupted); err != nil {
		t.Fatalf("corrupt bootstrap transport: %v", err)
	}
	if _, err := service.Bootstrap(ctx, device.tokenDigest); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("corrupt retry Bootstrap() = %v, want unavailable", err)
	}
}

func seedRemintedPolicySession(ctx context.Context, t *testing.T, harness *testdb.Harness, device policyDeviceFixture) endpoint.SessionTokenDigest {
	t.Helper()
	sessionID, challengeID := uuid.NewString(), uuid.NewString()
	digest := sha256.Sum256([]byte("reminted-policy-session-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp() + make_interval(secs => $6),clock_timestamp())`, challengeID, device.deviceID, device.keyID, []byte("remint-challenge"), []byte("remint-body"), int64(deviceauthv2.DeviceAuthenticationV2AuthenticationChallengeLifetimeSeconds)); err != nil {
		t.Fatalf("seed remint challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp() + make_interval(secs => $6),clock_timestamp() + make_interval(secs => $7))`, sessionID, device.deviceID, device.keyID, challengeID, digest[:], int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds), int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatalf("seed remint session: %v", err)
	}
	return endpoint.SessionTokenDigest(digest[:])
}
