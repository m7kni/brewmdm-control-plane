package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceadmission"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestAuthenticationChallengeUsesInstanceBoundAdmissionAndOneActiveSlot(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	body := authenticationChallengeBody(deviceID, keyID)

	service := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(1, 2))
	first, err := service.Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: body})
	if err != nil {
		t.Fatalf("Issue() known candidate: %v", err)
	}
	rawChallenge, err := base64.RawURLEncoding.DecodeString(first.Challenge)
	if err != nil || len(rawChallenge) != int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes) {
		t.Fatalf("issued challenge material len=%d err=%v", len(rawChallenge), err)
	}
	wantChallengeDigest := sha256.Sum256(rawChallenge)
	wantBodyDigest := sha256.Sum256(body)
	if first.InstanceID == "" || first.DeviceID != deviceID || first.KeyID != keyID || !bytes.Equal(first.ChallengeDigest, wantChallengeDigest[:]) || !bytes.Equal(first.BodyDigest, wantBodyDigest[:]) {
		t.Fatalf("issued challenge lost locked authority: %#v", first)
	}
	if got, want := first.ExpiresAt.Sub(first.IssuedAt), time.Duration(deviceauthv2.DeviceAuthenticationV2AuthenticationChallengeLifetimeSeconds)*time.Second; got != want {
		t.Fatalf("authentication challenge lifetime = %v, want generated protocol lifetime %v", got, want)
	}

	replacement := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(3, 4))
	second, err := replacement.Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: body})
	if err != nil {
		t.Fatalf("Issue() replacement: %v", err)
	}
	if second.ChallengeID == first.ChallengeID || second.Challenge == first.Challenge {
		t.Fatal("replacement reused challenge authority")
	}
	sessions := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	if _, err := sessions.Complete(ctx, AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: first.ChallengeID,
		IdempotencyDigest: []byte("first-session"), UnsignedBody: []byte("{}"),
	}, unexpectedAuthenticationVerifier{t: t}); !errors.Is(err, ErrDeviceAuthenticationUnavailable) {
		t.Fatalf("complete replaced challenge: %v, want unavailable", err)
	}
	var pending, replaced, budgets int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM device_authentication_challenges WHERE device_id = $1 AND key_id = $2 AND purpose = 'device-session' AND status = 'pending'),
		  (SELECT count(*) FROM device_authentication_challenges WHERE device_id = $1 AND key_id = $2 AND purpose = 'device-session' AND status = 'replaced' AND consumed_at IS NOT NULL),
		  (SELECT count(*) FROM device_authority_admission)`, deviceID, keyID).Scan(&pending, &replaced, &budgets); err != nil {
		t.Fatalf("read active challenge and admission state: %v", err)
	}
	if pending != int(deviceadmission.DeviceAdmissionActiveChallengeSlotsPerDeviceKey) || replaced != 1 || budgets != 0 {
		t.Fatalf("challenge/admission state pending=%d replaced=%d budgets=%d", pending, replaced, budgets)
	}
}

func TestAuthenticationChallengePreservesAdmissionState(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	instanceID := readInstanceID(ctx, t, harness)
	pre, err := derivePreResolutionAdmissionDigest(instanceID, deviceID, keyID)
	if err != nil {
		t.Fatal(err)
	}
	post := derivePostResolutionAdmissionDigest(instanceID, uuid.MustParse(deviceID), uuid.MustParse(keyID))
	if bytes.Equal(pre[:], post[:]) {
		t.Fatal("pre- and post-resolution admission domains collided")
	}
	request := AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)}

	seedExhaustedAdmission(ctx, t, harness, "pre-resolution", pre[:])
	service := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(5, 6))
	if _, err := service.Issue(ctx, request); err != nil {
		t.Fatalf("issue with pre-resolution state: %v", err)
	}
	assertExhaustedAdmission(ctx, t, harness, pre[:])

	if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM device_authority_admission`); err != nil {
		t.Fatalf("clear admission state: %v", err)
	}
	seedExhaustedAdmission(ctx, t, harness, "post-resolution", post[:])
	service = NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(7, 8))
	if _, err := service.Issue(ctx, request); err != nil {
		t.Fatalf("issue with post-resolution state: %v", err)
	}
	assertExhaustedAdmission(ctx, t, harness, post[:])
}

func assertExhaustedAdmission(ctx context.Context, t *testing.T, harness *testdb.Harness, digest []byte) {
	t.Helper()
	var failures int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT failures FROM device_authority_admission WHERE key_digest = $1`, digest).Scan(&failures); err != nil {
		t.Fatal(err)
	}
	if failures != int(deviceadmission.DeviceAdmissionFailedProofAttempts) {
		t.Fatalf("admission failures = %d, want full budget", failures)
	}
}

func TestAuthenticationChallengeDoesNotEnumerateUnknownOrRevokedCandidates(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	service := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(9, 10))
	unknownErr := issueChallengeError(ctx, service, uuid.NewString(), uuid.NewString())
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, deviceID); err != nil {
		t.Fatalf("revoke endpoint: %v", err)
	}
	revokedErr := issueChallengeError(ctx, service, deviceID, keyID)
	if !errors.Is(unknownErr, ErrDeviceAuthenticationUnavailable) || !errors.Is(revokedErr, ErrDeviceAuthenticationUnavailable) || unknownErr.Error() != revokedErr.Error() {
		t.Fatalf("candidate errors enumerated state: unknown=%v revoked=%v", unknownErr, revokedErr)
	}
	assertNoDeviceSessionChallenge(ctx, t, harness)
}

func issueChallengeError(ctx context.Context, service *AuthenticationChallengeService, deviceID, keyID string) error {
	_, err := service.Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)})
	return err
}

func authenticationChallengeBody(deviceID, keyID string) []byte {
	return []byte(`{"deviceId":"` + deviceID + `","keyId":"` + keyID + `"}`)
}

func capableAuthenticationChallengeBody(deviceID, keyID string) []byte {
	return []byte(`{"deviceId":"` + deviceID + `","keyId":"` + keyID + `","readerCapabilities":["upgrade-safety-reader/v1"]}`)
}

// startDeviceSchema returns a harness holding the device authentication
// fragment subset, built without the migration ledger, on its own clone of the
// binary's template.
func startDeviceSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql", "000000000173_device_session_reader_capabilities.sql", "000000000180_mdm_enrolments.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build test schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedManagedDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	deviceID, keyID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH enrolled AS (SELECT clock_timestamp() AS at)
INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, last_seen_at)
SELECT $1, 'Authentication endpoint', 'test', 'active', gen_random_uuid(), at, at FROM enrolled`, deviceID); err != nil {
		t.Fatalf("seed managed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("public-key")); err != nil {
		t.Fatalf("seed active device key: %v", err)
	}
	return deviceID, keyID
}

func readInstanceID(ctx context.Context, t *testing.T, harness *testdb.Harness) uuid.UUID {
	t.Helper()
	var value string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&value); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	return uuid.MustParse(value)
}

func seedExhaustedAdmission(ctx context.Context, t *testing.T, harness *testdb.Harness, kind string, digest []byte) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authority_admission (key_digest, key_kind, failures, window_started_at, expires_at)
		VALUES ($1, $2, $3, clock_timestamp(), clock_timestamp() + make_interval(secs => $4))`,
		digest, kind, int32(deviceadmission.DeviceAdmissionFailedProofAttempts), int64(deviceadmission.DeviceAdmissionFailedProofWindowSeconds)); err != nil {
		t.Fatalf("seed exhausted %s admission: %v", kind, err)
	}
}

func assertNoDeviceSessionChallenge(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authentication_challenges WHERE purpose = 'device-session'`).Scan(&count); err != nil {
		t.Fatalf("count device-session challenges: %v", err)
	}
	if count != 0 {
		t.Fatalf("rejected challenge request created %d row(s)", count)
	}
}

func deviceChallengeRandomSource(uuidByte, challengeByte byte) *bytes.Reader {
	material := append(bytes.Repeat([]byte{uuidByte}, 16), bytes.Repeat([]byte{challengeByte}, int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes))...)
	return bytes.NewReader(material)
}
