package device

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceadmission"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
)

func TestRotationUsesLockedDualProofAndReplaysWithoutCredential(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	currentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proposedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceID, keyID, sessionID, authenticationChallengeID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := []byte("active-rotation-session")
	tokenDigest := sha256.Sum256(token)
	currentPublic := p256PublicBytes(t, currentKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES ($1::uuid,'Rotation endpoint ' || $1::uuid::text,'test','active',gen_random_uuid(),clock_timestamp())`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, currentPublic); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES ($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, authenticationChallengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, deviceID, keyID, authenticationChallengeID, tokenDigest[:]); err != nil {
		t.Fatal(err)
	}
	proposedPublic := p256PublicBytes(t, proposedKey)
	initiation, _ := json.Marshal(map[string]any{"messageType": "device-key-rotation-initiation", "protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion, "proposedPublicKey": base64.RawURLEncoding.EncodeToString(proposedPublic)})
	service := NewRotationService(harness.ApplicationPool(), audit.NewPostgresAppender(), rand.Reader, command.NewStore(harness.ApplicationPool()))
	challenges, err := service.IssueChallenges(ctx, RotationChallengeRequest{SessionTokenDigest: tokenDigest[:], ProposedPublicKey: base64.RawURLEncoding.EncodeToString(proposedPublic), UnsignedBody: initiation})
	if err != nil {
		t.Fatalf("IssueChallenges: %v", err)
	}
	if err := devicelifecycle.ValidateRotationChallengePair(challenges.Authorize, challenges.Possession); err != nil {
		t.Fatalf("challenge pair: %v", err)
	}
	authorizeSignature := signLifecycle(t, currentKey, challenges.Authorize)
	possessionSignature := signLifecycle(t, proposedKey, challenges.Possession)
	completion, _ := json.Marshal(map[string]any{"messageType": "device-key-rotation-completion", "protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion, "authorizeProof": map[string]any{"proofKind": "device-key-rotation-authorize", "challengeId": challenges.Authorize.ChallengeID, "signature": authorizeSignature}, "possessionProof": map[string]any{"proofKind": "device-key-rotation-possession", "challengeId": challenges.Possession.ChallengeID, "signature": possessionSignature}})
	request := RotationCompletionRequest{SessionTokenDigest: tokenDigest[:], TerminalReplayDigest: RotationTerminalReplayDigest(token), OperationID: challenges.Authorize.OperationID, IdempotencyDigest: endpoint.IdempotencyDigest([]byte("rotation-idempotency")), UnsignedBody: completion, AuthorizeProof: devicelifecycle.RotationProof{ProofKind: "device-key-rotation-authorize", ChallengeID: challenges.Authorize.ChallengeID, Signature: authorizeSignature}, PossessionProof: devicelifecycle.RotationProof{ProofKind: "device-key-rotation-possession", ChallengeID: challenges.Possession.ChallengeID, Signature: possessionSignature}}
	wrongKind := request
	wrongKind.AuthorizeProof.ProofKind = "device-key-rotation-possession"
	if _, err := service.Complete(ctx, wrongKind); !errors.Is(err, ErrDeviceRotationUnauthorized) {
		t.Fatalf("wrong authorize proof kind error = %v, want %v", err, ErrDeviceRotationUnauthorized)
	}
	issued, err := service.Complete(ctx, request)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if issued.CredentialState != endpoint.CredentialIssued || issued.SessionToken == "" || issued.Receipt.Generation != 2 || issued.Receipt.AuthorityVersion != 2 || issued.Receipt.OldKeyID != keyID {
		t.Fatalf("issued result: %#v", issued)
	}
	var terminalDigest, storedIdempotency, storedFingerprint []byte
	var operationKind, operationID string
	var committedAt, terminalExpiresAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT locator_digest,operation_kind,operation_id,idempotency_digest,request_fingerprint,committed_at,expires_at FROM device_key_rotation_terminal_replays`).Scan(&terminalDigest, &operationKind, &operationID, &storedIdempotency, &storedFingerprint, &committedAt, &terminalExpiresAt); err != nil {
		t.Fatalf("read terminal replay locator: %v", err)
	}
	completionFingerprint := sha256.Sum256(completion)
	if !bytes.Equal(terminalDigest, request.TerminalReplayDigest) || bytes.Equal(terminalDigest, tokenDigest[:]) || operationKind != "key-rotation" || operationID != request.OperationID || !bytes.Equal(storedIdempotency, request.IdempotencyDigest) || !bytes.Equal(storedFingerprint, completionFingerprint[:]) || terminalExpiresAt.Sub(committedAt) != time.Duration(devicelifecycle.DeviceLifecycleV1TerminalReplayRetentionSeconds)*time.Second {
		t.Fatalf("terminal replay binding digest=%x operation=%s/%s idempotency=%x fingerprint=%x retention=%s", terminalDigest, operationKind, operationID, storedIdempotency, storedFingerprint, terminalExpiresAt.Sub(committedAt))
	}
	replay, err := service.Complete(ctx, request)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if replay.CredentialState != endpoint.CredentialNotReissued || replay.SessionToken != "" || replay.Receipt != issued.Receipt {
		t.Fatalf("replay: %#v", replay)
	}
	differentIdempotencyKey := request
	differentIdempotencyKey.IdempotencyDigest = endpoint.IdempotencyDigest([]byte("different-rotation-idempotency"))
	if _, err := service.Complete(ctx, differentIdempotencyKey); !errors.Is(err, ErrDeviceRotationConflict) {
		t.Fatalf("different idempotency key replay error = %v, want %v", err, ErrDeviceRotationConflict)
	}
	var auditEvents, outboxEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='device.key.rotated'),(SELECT count(*) FROM outbox_events)`).Scan(&auditEvents, &outboxEvents); err != nil {
		t.Fatal(err)
	}
	if auditEvents != 1 || outboxEvents != 1 {
		t.Fatalf("replay evidence audit=%d outbox=%d, want one each", auditEvents, outboxEvents)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_key_rotation_terminal_replays SET receipt=jsonb_set(receipt,'{generation}','0'::jsonb)`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnavailable) {
		t.Fatalf("corrupt terminal receipt error = %v, want %v", err, ErrDeviceRotationUnavailable)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_key_rotation_terminal_replays SET committed_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnauthorized) {
		t.Fatalf("expired terminal replay error = %v, want %v", err, ErrDeviceRotationUnauthorized)
	}
	var oldStatus, newStatus, oldSessionStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT old_key.status,new_key.status,old_session.status FROM device_keys old_key JOIN device_keys new_key ON new_key.device_id=old_key.device_id AND new_key.id=$2 JOIN device_sessions old_session ON old_session.id=$3 WHERE old_key.id=$1`, keyID, issued.Receipt.NewKeyID, sessionID).Scan(&oldStatus, &newStatus, &oldSessionStatus); err != nil {
		t.Fatal(err)
	}
	if oldStatus != "revoked" || newStatus != "active" || oldSessionStatus != "revoked" {
		t.Fatalf("statuses old=%s new=%s session=%s", oldStatus, newStatus, oldSessionStatus)
	}
}

func TestRotationReplacesPredecessorChallenges(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	predecessor := fixture.completionRequest(t)
	replacement := fixture.completionRequest(t)
	if _, err := fixture.rotation.Complete(ctx, predecessor); !errors.Is(err, ErrDeviceRotationConflict) {
		t.Fatalf("replaced completion error = %v, want %v", err, ErrDeviceRotationConflict)
	}
	var operationStatus string
	var replacedChallenges, evidence int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status,(SELECT count(*) FROM device_key_rotation_challenges WHERE operation_id=$1 AND status='replaced'),(SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox_events)+(SELECT count(*) FROM device_key_rotation_terminal_replays) FROM device_key_rotation_operations WHERE id=$1`, predecessor.OperationID).Scan(&operationStatus, &replacedChallenges, &evidence); err != nil {
		t.Fatal(err)
	}
	if operationStatus != "replaced" || replacedChallenges != 2 || evidence != 0 {
		t.Fatalf("predecessor status=%s challenges=%d evidence=%d", operationStatus, replacedChallenges, evidence)
	}
	if result, err := fixture.rotation.Complete(ctx, replacement); err != nil || result.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("replacement completion result=%#v err=%v", result, err)
	}
}

func TestRotationRejectsCorruptDurableChallengeWithoutMutation(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	request := fixture.completionRequest(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_key_rotation_challenges SET challenge_digest=$2 WHERE operation_id=$1 AND proof_kind='device-key-rotation-authorize'`, request.OperationID, bytes.Repeat([]byte{0x7f}, sha256.Size)); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.rotation.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnavailable) {
		t.Fatalf("corrupt challenge error = %v, want %v", err, ErrDeviceRotationUnavailable)
	}
	assertRotationRolledBack(ctx, t, harness, request.OperationID, fixture.deviceID)
}

func TestRotationInvalidProofAdmissionAndAuditRollback(t *testing.T) {
	t.Parallel()
	t.Run("budget", func(t *testing.T) {
		harness := startRotationServiceSchema(t)
		ctx := context.Background()
		fixture := newWave1RotationFixture(ctx, t, harness)
		request := fixture.completionRequest(t)
		request.AuthorizeProof.Signature = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(devicelifecycle.DeviceLifecycleV1SignatureBytes)))
		for attempt := uint64(0); attempt < deviceadmission.DeviceAdmissionFailedProofAttempts; attempt++ {
			if _, err := fixture.rotation.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnauthorized) {
				t.Fatalf("invalid proof attempt %d error = %v", attempt, err)
			}
		}
		if _, err := fixture.rotation.Complete(ctx, request); !errors.Is(err, ErrDeviceAdmissionExceeded) {
			t.Fatalf("exhausted admission error = %v, want %v", err, ErrDeviceAdmissionExceeded)
		}
		var admissionRows int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authority_admission`).Scan(&admissionRows); err != nil {
			t.Fatal(err)
		}
		if admissionRows != 2 {
			t.Fatalf("admission rows = %d, want 2", admissionRows)
		}
		var anomalyCount int
		var anomalyClass, ceremony, expected, observed, disposition, auditDeviceID, auditKeyID, auditOperationID string
		if err := harness.ApplicationPool().QueryRow(ctx, `
			SELECT count(*), min(data->>'anomalyClass'), min(data->>'ceremony'), min(data->>'expected'),
			       min(data->>'observed'), min(data->>'disposition'), min(data->>'deviceId'),
			       min(data->>'keyId'), min(data->>'operationId')
			FROM audit_events
			WHERE event_type = 'device.authentication.anomaly' AND subject_id = $1`, fixture.deviceID).Scan(
			&anomalyCount, &anomalyClass, &ceremony, &expected, &observed, &disposition,
			&auditDeviceID, &auditKeyID, &auditOperationID,
		); err != nil {
			t.Fatalf("read invalid rotation-proof anomaly: %v", err)
		}
		if anomalyCount != int(deviceadmission.DeviceAdmissionFailedProofAttempts) || anomalyClass != "rotation-current-proof-verification-failed" || ceremony != "device-key-rotation" || expected != "current-key-proof-valid" || observed != "current-key-proof-invalid" || disposition != "refused" || auditDeviceID != fixture.deviceID || auditKeyID != fixture.keyID || auditOperationID != request.OperationID {
			t.Fatalf("invalid rotation-proof anomaly count=%d class=%q ceremony=%q expected=%q observed=%q disposition=%q device=%q key=%q operation=%q", anomalyCount, anomalyClass, ceremony, expected, observed, disposition, auditDeviceID, auditKeyID, auditOperationID)
		}
	})

	t.Run("audit dependency", func(t *testing.T) {
		harness := startRotationServiceSchema(t)
		ctx := context.Background()
		fixture := newWave1RotationFixture(ctx, t, harness)
		request := fixture.completionRequest(t)
		request.AuthorizeProof.Signature = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(devicelifecycle.DeviceLifecycleV1SignatureBytes)))
		service := NewRotationService(harness.ApplicationPool(), failingRevocationAppender{err: errors.New("audit unavailable")}, rand.Reader, command.NewStore(harness.ApplicationPool()))
		if _, err := service.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnavailable) {
			t.Fatalf("audit dependency error = %v, want %v", err, ErrDeviceRotationUnavailable)
		}
		assertRotationRolledBack(ctx, t, harness, request.OperationID, fixture.deviceID)
		var admissionRows int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authority_admission`).Scan(&admissionRows); err != nil {
			t.Fatal(err)
		}
		if admissionRows != 0 {
			t.Fatalf("rolled-back admission rows = %d", admissionRows)
		}
	})

	t.Run("commit audit dependency", func(t *testing.T) {
		harness := startRotationServiceSchema(t)
		ctx := context.Background()
		fixture := newWave1RotationFixture(ctx, t, harness)
		request := fixture.completionRequest(t)
		service := NewRotationService(harness.ApplicationPool(), failingRevocationAppender{err: errors.New("audit unavailable")}, rand.Reader, command.NewStore(harness.ApplicationPool()))
		if _, err := service.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnavailable) {
			t.Fatalf("commit audit dependency error = %v, want %v", err, ErrDeviceRotationUnavailable)
		}
		assertRotationRolledBack(ctx, t, harness, request.OperationID, fixture.deviceID)
	})
}

func assertRotationRolledBack(ctx context.Context, t *testing.T, harness *testdb.Harness, operationID, deviceID string) {
	t.Helper()
	var operationStatus string
	var activeKeys, terminalRows, audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status,(SELECT count(*) FROM device_keys WHERE device_id=$2 AND status='active'),(SELECT count(*) FROM device_key_rotation_terminal_replays),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events) FROM device_key_rotation_operations WHERE id=$1`, operationID, deviceID).Scan(&operationStatus, &activeKeys, &terminalRows, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if operationStatus != "pending" || activeKeys != 1 || terminalRows != 0 || audits != 0 || outbox != 0 {
		t.Fatalf("rollback status=%s activeKeys=%d terminal=%d audit=%d outbox=%d", operationStatus, activeKeys, terminalRows, audits, outbox)
	}
}

func signLifecycle(t *testing.T, key *ecdsa.PrivateKey, envelope devicelifecycle.SignedEnvelope) string {
	t.Helper()
	raw, err := devicelifecycle.BuildSignedBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(new(big.Int).Set(key.Curve.Params().N), 1)
	if s.Cmp(half) > 0 {
		s.Sub(key.Curve.Params().N, s)
	}
	size := (key.Params().N.BitLen() + 7) / 8
	value := make([]byte, size*2)
	r.FillBytes(value[:size])
	s.FillBytes(value[size:])
	return base64.RawURLEncoding.EncodeToString(value)
}

// startRotationServiceSchema returns a harness holding the full schema, built
// without the migration ledger, on its own clone of the binary's template.
func startRotationServiceSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	harness := testdb.StartWithSchema(t, rotationServiceSchemaSource(t))
	defaultEndpointPlatform(t.Context(), t, harness)
	return harness
}

// defaultEndpointPlatform fills the columns the hand-written rotation seeds do
// not name.
func defaultEndpointPlatform(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE managed_endpoints ALTER COLUMN platform SET DEFAULT 'macos', ALTER COLUMN homebrew_prefix SET DEFAULT '/opt/homebrew'`); err != nil {
		t.Fatal(err)
	}
}

func rotationServiceSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func p256PublicBytes(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	value, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode P-256 public key: %v", err)
	}
	return value
}

// The Linux root signer keeps one key and signs no rotation, so the server
// starts none for a Linux device.
func TestRotationIsRefusedForALinuxDevice(t *testing.T) {
	harness := startRotationServiceSchema(t)
	ctx := t.Context()
	fixture := newWave1RotationFixture(ctx, t, harness)
	setPlatform := func(platform, prefix string) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform=$2,homebrew_prefix=$3 WHERE id=$1`, fixture.deviceID, platform, prefix); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proposed := base64.RawURLEncoding.EncodeToString(p256PublicBytes(t, key))
	request := RotationChallengeRequest{
		SessionTokenDigest: fixture.tokenDigest, ProposedPublicKey: proposed,
		UnsignedBody: []byte(`{"messageType":"device-key-rotation-initiation","protocolVersion":1,"proposedPublicKey":"` + proposed + `"}`),
	}
	setPlatform("linux", "/home/linuxbrew/.linuxbrew")
	if _, err := fixture.rotation.IssueChallenges(ctx, request); !errors.Is(err, ErrDeviceRotationConflict) {
		t.Fatalf("rotation of a Linux device = %v, want %v", err, ErrDeviceRotationConflict)
	}
	var operations int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_key_rotation_operations`).Scan(&operations); err != nil || operations != 0 {
		t.Fatalf("rotation operations = %d, %v, want none", operations, err)
	}
	// The platform was the only reason.
	setPlatform("macos", "/opt/homebrew")
	if _, err := fixture.rotation.IssueChallenges(ctx, request); err != nil {
		t.Fatalf("rotation of a Mac = %v", err)
	}
}
