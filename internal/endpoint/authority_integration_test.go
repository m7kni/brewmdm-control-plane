package endpoint_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

type acceptingVerifier struct {
	got chan<- endpoint.ProofExpectation
}

func (verifier acceptingVerifier) Verify(_ context.Context, expected endpoint.ProofExpectation) error {
	verifier.got <- expected
	return nil
}

func (verifier acceptingVerifier) VerifyEnrollmentCommitment(_ context.Context, expected endpoint.EnrollmentCommitmentExpectation) error {
	verifier.got <- endpoint.ProofExpectation{
		InstanceID: expected.InstanceID, Purpose: "enrollment-commitment", DeviceID: expected.DeviceID,
		KeyID: expected.KeyID, PublicKey: expected.PublicKey, ChallengeID: expected.ChallengeID,
		ChallengeDigest: expected.ChallengeDigest, BodyDigest: expected.BodyDigest, Method: expected.Method,
		Route: expected.Route, IssuedAtUnix: expected.IssuedAtUnix, ExpiresAtUnix: expected.ExpiresAtUnix,
	}
	return nil
}

type unexpectedVerifier struct {
	t *testing.T
}

type capturingEnrollmentCommitmentVerifier struct {
	got chan<- endpoint.EnrollmentCommitmentExpectation
}

type rejectingEnrollmentCommitmentVerifier struct{}

func (verifier capturingEnrollmentCommitmentVerifier) VerifyEnrollmentCommitment(_ context.Context, expected endpoint.EnrollmentCommitmentExpectation) error {
	verifier.got <- expected
	return nil
}

func (rejectingEnrollmentCommitmentVerifier) VerifyEnrollmentCommitment(context.Context, endpoint.EnrollmentCommitmentExpectation) error {
	return errors.New("invalid enrollment commitment")
}

func (verifier unexpectedVerifier) Verify(context.Context, endpoint.ProofExpectation) error {
	verifier.t.Helper()
	verifier.t.Fatal("terminal completion replay must not verify proof again")
	return nil
}

func (verifier unexpectedVerifier) VerifyEnrollmentCommitment(context.Context, endpoint.EnrollmentCommitmentExpectation) error {
	verifier.t.Helper()
	verifier.t.Fatal("terminal completion replay must not verify enrollment commitment again")
	return nil
}

type rejectedAuditAppender struct{}

func (rejectedAuditAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit unavailable")
}

type enrollmentPolicyRecorder struct {
	epoch    int64
	nilEpoch bool
	record   func(context.Context, pgx.Tx, string, string, string, endpoint.EnrollmentPolicyCommitment) (endpoint.EnrollmentPolicyCommitment, error)
}

func (recorder enrollmentPolicyRecorder) LockEnrollmentPolicyCommitment(context.Context, pgx.Tx) (*int64, error) {
	if recorder.nilEpoch {
		return nil, nil
	}
	epoch := recorder.epoch
	return &epoch, nil
}

func (recorder enrollmentPolicyRecorder) RecordEnrollmentPolicyBootstrap(ctx context.Context, tx pgx.Tx, deviceID, keyID, sessionID string, expected endpoint.EnrollmentPolicyCommitment) (endpoint.EnrollmentPolicyCommitment, error) {
	if recorder.record != nil {
		return recorder.record(ctx, tx, deviceID, keyID, sessionID, expected)
	}
	return expected, nil
}

func testEnrollmentPolicyRecorder() endpoint.EnrollmentPolicyRecorder {
	return enrollmentPolicyRecorder{epoch: 1}
}

func TestClaimProofApprovalAndConsumptionAreAtomicAndOneTime(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()

	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, _ := seedPendingClaim(ctx, t, harness)
	gotExpectation := make(chan endpoint.ProofExpectation, 1)
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return endpoint.VerifyPendingClaimProof(ctx, tx, endpoint.ClaimProofRequest{
			ClaimID: claimID, SecretDigest: secretDigest,
		}, acceptingVerifier{got: gotExpectation})
	}); err != nil {
		t.Fatalf("VerifyPendingClaimProof() error = %v", err)
	}
	expectation := <-gotExpectation
	if expectation.InstanceID == "" || expectation.Purpose != "claim-possession" || expectation.DeviceID == "" || expectation.KeyID == "" || expectation.ChallengeID == "" {
		t.Fatalf("proof expectation did not contain locked instance/claim authority: %#v", expectation)
	}
	assertClaimStatus(ctx, t, harness, claimID, "proof_verified")

	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := endpoint.ApproveProofVerifiedClaim(ctx, tx, endpoint.ApprovalRequest{
			OwnerUserID: ownerID, SessionID: sessionID, ClaimID: claimID,
			IdempotencyDigest: []byte("approval-receipt"), RequestFingerprint: []byte("approval-request"), Decision: "approved",
		}, audit.NewPostgresAppender())
		return err
	}); err != nil {
		t.Fatalf("ApproveProofVerifiedClaim() error = %v", err)
	}
	assertClaimStatus(ctx, t, harness, claimID, "approved")
	seedConsumptionChallenge(ctx, t, harness, claimID)

	service := endpoint.NewClaimCompletionService(harness.ApplicationPool(), rejectedAuditAppender{}, testEnrollmentPolicyRecorder())
	request := completionRequest(claimID, secretDigest, []byte("completion-receipt"))
	result, err := service.Complete(ctx, request, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) { // A fault, not a refusal of the claim (#4812).
		t.Fatalf("completion audit failure = %v, want a fault and no refusal", err)
	}
	if result.SessionToken != "" {
		t.Fatal("failed completion returned a session token")
	}
	assertClaimStatus(ctx, t, harness, claimID, "approved")
	consumptionExpectation := make(chan endpoint.EnrollmentCommitmentExpectation, 1)
	service = endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
	result, err = service.Complete(ctx, request, capturingEnrollmentCommitmentVerifier{got: consumptionExpectation})
	if err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	if result.CredentialState != endpoint.CredentialIssued || result.SessionToken == "" {
		t.Fatalf("completion result = %#v, want one issued token", result)
	}
	if result.Receipt.Placement != nil {
		t.Fatalf("completion receipt placement = %q, want null when the approved claim has no placement", *result.Receipt.Placement)
	}
	var proposedAuthorityVersion, storedAuthorityVersion int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT claim.proposed_device_authority_version, endpoint.authority_version FROM device_enrollment_claims AS claim JOIN managed_endpoints AS endpoint ON endpoint.id=claim.reserved_device_id WHERE claim.id=$1`, claimID).Scan(&proposedAuthorityVersion, &storedAuthorityVersion); err != nil {
		t.Fatalf("read committed authority floor: %v", err)
	}
	if result.Receipt.DeviceAuthorityVersion != proposedAuthorityVersion || storedAuthorityVersion != proposedAuthorityVersion || result.Receipt.ExpectedPolicyKeyEpoch == nil || *result.Receipt.ExpectedPolicyKeyEpoch <= 0 {
		t.Fatalf("completion floors receipt=%#v proposed=%d stored=%d", result.Receipt, proposedAuthorityVersion, storedAuthorityVersion)
	}
	initialReceiptJSON, err := json.Marshal(result.Receipt)
	if err != nil {
		t.Fatalf("marshal null-placement receipt: %v", err)
	}
	var initialReceipt map[string]any
	if err := json.Unmarshal(initialReceiptJSON, &initialReceipt); err != nil {
		t.Fatalf("unmarshal null-placement receipt: %v", err)
	}
	if placement, ok := initialReceipt["placement"]; !ok || placement != nil {
		t.Fatalf("completion receipt JSON placement = %#v, want explicit null", placement)
	}
	rawSessionToken, err := base64.RawURLEncoding.DecodeString(result.SessionToken)
	if err != nil || len(rawSessionToken) != int(deviceauthv2.DeviceAuthenticationV2CredentialBytes) {
		t.Fatalf("issued session token is not the generated protocol credential: length=%d err=%v", len(rawSessionToken), err)
	}
	wantTokenDigest := sha256.Sum256(rawSessionToken)
	var storedTokenDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT token_digest FROM device_sessions WHERE id = $1`, result.Receipt.SessionID).Scan(&storedTokenDigest); err != nil {
		t.Fatalf("read generated session token digest: %v", err)
	}
	if !bytes.Equal(storedTokenDigest, wantTokenDigest[:]) {
		t.Fatal("stored token digest was not derived from the exact issued session token")
	}
	if got, want := result.Receipt.SessionIdleExpiresAt.Sub(result.Receipt.EnrolledAt), time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds)*time.Second; got != want {
		t.Fatalf("idle lifetime = %v, want generated protocol lifetime %v", got, want)
	}
	if got, want := result.Receipt.SessionAbsoluteExpiresAt.Sub(result.Receipt.EnrolledAt), time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)*time.Second; got != want {
		t.Fatalf("absolute lifetime = %v, want generated protocol lifetime %v", got, want)
	}
	if got := <-consumptionExpectation; got.InstanceID == "" || got.Commitment.DeviceAuthorityVersion != result.Receipt.DeviceAuthorityVersion || got.Commitment.ExpectedPolicyKeyEpoch == nil || result.Receipt.ExpectedPolicyKeyEpoch == nil || *got.Commitment.ExpectedPolicyKeyEpoch != *result.Receipt.ExpectedPolicyKeyEpoch {
		t.Fatalf("consumption proof expectation = %#v, want receipt commitment %#v", got, result.Receipt)
	}
	assertClaimStatus(ctx, t, harness, claimID, "consumed")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET created_at = clock_timestamp() - interval '2 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, claimID); err != nil {
		t.Fatalf("expire completed claim: %v", err)
	}
	replay, err := service.Complete(ctx, request, unexpectedVerifier{t: t})
	if err != nil {
		t.Fatalf("exact completion replay error = %v", err)
	}
	if replay.CredentialState != endpoint.CredentialNotReissued || replay.SessionToken != "" {
		t.Fatalf("completion replay = %#v, want receipt without token", replay)
	}
	if !reflect.DeepEqual(replay.Receipt, result.Receipt) {
		t.Fatalf("completion replay receipt = %#v, want byte-stable typed receipt %#v", replay.Receipt, result.Receipt)
	}
	for name, corrupt := range map[string]func(map[string]any){
		"missing authority floor": func(receipt map[string]any) { delete(receipt, "deviceAuthorityVersion") },
		"zero authority floor":    func(receipt map[string]any) { receipt["deviceAuthorityVersion"] = 0 },
		"missing policy epoch":    func(receipt map[string]any) { delete(receipt, "expectedPolicyKeyEpoch") },
		"null policy epoch":       func(receipt map[string]any) { receipt["expectedPolicyKeyEpoch"] = nil },
		"unknown floor field":     func(receipt map[string]any) { receipt["unexpectedFloor"] = true },
	} {
		t.Run("corrupt replay receipt "+name, func(t *testing.T) {
			var receipt map[string]any
			if err := json.Unmarshal(initialReceiptJSON, &receipt); err != nil {
				t.Fatal(err)
			}
			corrupt(receipt)
			raw, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_authority_receipts SET receipt=$2::jsonb WHERE idempotency_digest=$1`, request.IdempotencyDigest, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Complete(ctx, request, unexpectedVerifier{t: t}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
				t.Fatalf("corrupt receipt replay = %v, want generic unavailable", err)
			}
		})
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_authority_receipts SET receipt=$2::jsonb WHERE idempotency_digest=$1`, request.IdempotencyDigest, initialReceiptJSON); err != nil {
		t.Fatal(err)
	}
	changed := request
	changed.UnsignedBody = []byte(`{"operation":"changed"}`)
	if _, err := service.Complete(ctx, changed, unexpectedVerifier{t: t}); !errors.Is(err, endpoint.ErrClaimCompletionConflict) {
		t.Fatalf("changed idempotency reuse error = %v, want generic conflict", err)
	}
	assertActiveCompletionHierarchy(ctx, t, harness, result.Receipt.SessionID)
	var enrollmentApproverID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT enrollment_approving_owner_user_id FROM managed_endpoints WHERE id = $1`, result.Receipt.DeviceID).Scan(&enrollmentApproverID); err != nil {
		t.Fatalf("read enrollment approver attribution: %v", err)
	}
	if enrollmentApproverID != ownerID {
		t.Fatalf("enrollment approver attribution = %q, want approving owner %q", enrollmentApproverID, ownerID)
	}

	var auditEvents, outboxEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type IN ('device.enrollment.approved', 'device.enrollment.completed')`).Scan(&auditEvents); err != nil {
		t.Fatalf("read audit effects: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_events`).Scan(&outboxEvents); err != nil {
		t.Fatalf("read outbox effects: %v", err)
	}
	if auditEvents != 2 || outboxEvents != 2 {
		t.Fatalf("sealed effects audit=%d outbox=%d, want 2 each", auditEvents, outboxEvents)
	}
}

func TestFreshEnrollmentRefusesAmbiguousActiveNameUntilExplicitRetirement(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)

	firstClaimID, firstSecretDigest, firstLocatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, sessionID, firstClaimID, firstLocatorDigest)
	seedConsumptionChallenge(ctx, t, harness, firstClaimID)
	service := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
	first, err := service.Complete(ctx, completionRequest(firstClaimID, firstSecretDigest, fixedDigest(21)), acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err != nil {
		t.Fatalf("complete original enrollment: %v", err)
	}

	secondClaimID, secondSecretDigest, secondLocatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, sessionID, secondClaimID, secondLocatorDigest)
	seedConsumptionChallenge(ctx, t, harness, secondClaimID)
	secondRequest := completionRequest(secondClaimID, secondSecretDigest, fixedDigest(22))
	unauthorizedRequest := secondRequest
	unauthorizedRequest.SecretDigest = endpoint.ClaimSecretDigest([]byte("wrong-secret"))
	if _, err := service.Complete(ctx, unauthorizedRequest, unexpectedVerifier{t: t}); !errors.Is(err, endpoint.ErrClaimUnavailable) || errors.Is(err, endpoint.ErrClaimCompletionActiveNameConflict) {
		t.Fatalf("unauthorized name probe error = %v, want opaque claim unavailable", err)
	}
	if _, err := service.Complete(ctx, secondRequest, rejectingEnrollmentCommitmentVerifier{}); !errors.Is(err, endpoint.ErrClaimUnavailable) || errors.Is(err, endpoint.ErrClaimCompletionActiveNameConflict) {
		t.Fatalf("invalid-proof name probe error = %v, want opaque claim unavailable", err)
	}
	second, secondErr := service.Complete(ctx, secondRequest, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	var activeEndpoints, allEndpoints, keys, sessions, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'active'), count(*),
		       (SELECT count(*) FROM device_keys),
		       (SELECT count(*) FROM device_sessions),
		       (SELECT count(*) FROM device_authority_receipts WHERE operation = 'claim-consumption')
		FROM managed_endpoints`).Scan(&activeEndpoints, &allEndpoints, &keys, &sessions, &receipts); err != nil {
		t.Fatalf("read enrollment and quota effects: %v", err)
	}
	if !errors.Is(secondErr, endpoint.ErrClaimCompletionActiveNameConflict) || second.SessionToken != "" || activeEndpoints != 1 || allEndpoints != 1 || keys != 1 || sessions != 1 || receipts != 1 {
		t.Fatalf("ambiguous fresh enrollment result=%#v err=%v active/all/keys/sessions/receipts=%d/%d/%d/%d/%d, want conflict, no credential, and 1/1/1/1/1", second, secondErr, activeEndpoints, allEndpoints, keys, sessions, receipts)
	}
	assertClaimStatus(ctx, t, harness, secondClaimID, "approved")
	var refusalReason string
	var refusedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT completion_refusal_reason, completion_refused_at FROM device_enrollment_claims WHERE id = $1`, secondClaimID).Scan(&refusalReason, &refusedAt); err != nil {
		t.Fatalf("read closed completion refusal: %v", err)
	}
	if refusalReason != "active-name-conflict" || refusedAt.IsZero() {
		t.Fatalf("closed completion refusal = %q/%v, want active-name-conflict and timestamp", refusalReason, refusedAt)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE managed_endpoints
		SET status = 'revoked', revoked_at = clock_timestamp()
		WHERE id = $1 AND status = 'active'`, first.Receipt.DeviceID); err != nil {
		t.Fatalf("explicitly retire original endpoint: %v", err)
	}
	completed, err := service.Complete(ctx, secondRequest, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued || completed.SessionToken == "" {
		t.Fatalf("complete enrollment after explicit retirement result=%#v err=%v", completed, err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'active'), count(*)
		FROM managed_endpoints`).Scan(&activeEndpoints, &allEndpoints); err != nil {
		t.Fatalf("read post-retirement active quota: %v", err)
	}
	if activeEndpoints != 1 || allEndpoints != 2 {
		t.Fatalf("post-retirement active/all endpoints=%d/%d, want 1/2", activeEndpoints, allEndpoints)
	}
	var refusalCleared bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT completion_refusal_reason IS NULL AND completion_refused_at IS NULL FROM device_enrollment_claims WHERE id = $1`, secondClaimID).Scan(&refusalCleared); err != nil {
		t.Fatalf("read cleared completion refusal: %v", err)
	}
	if !refusalCleared {
		t.Fatal("successful retry retained stale completion refusal")
	}
}

func TestClaimCompletionReceiptProjectsLockedEnrollmentDetailsAcrossReplay(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	const deviceName = "Approved Build Mac"
	const placement = "engineering/build"
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET proposed_name = $2, proposed_placement = $3 WHERE id = $1`, claimID, deviceName, placement); err != nil {
		t.Fatalf("set approved enrollment projection: %v", err)
	}
	var storedInstanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&storedInstanceID); err != nil {
		t.Fatalf("read stored instance identity: %v", err)
	}
	approveClaim(ctx, t, harness, ownerID, sessionID, claimID, locatorDigest)
	seedConsumptionChallenge(ctx, t, harness, claimID)

	service := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), enrollmentPolicyRecorder{epoch: 1})
	request := completionRequest(claimID, secretDigest, []byte("projected-completion"))
	issued, err := service.Complete(ctx, request, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err != nil {
		t.Fatalf("issued completion: %v", err)
	}
	if issued.Receipt.InstanceID != storedInstanceID || issued.Receipt.DeviceName != deviceName || issued.Receipt.Placement == nil || *issued.Receipt.Placement != placement {
		t.Fatalf("issued receipt projection = %#v, want stored instance and approved device details", issued.Receipt)
	}
	var endpointName, endpointVariant string
	var endpointPlacement *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT name, placement, endpoint_update_variant FROM managed_endpoints WHERE id = $1`, issued.Receipt.DeviceID).Scan(&endpointName, &endpointPlacement, &endpointVariant); err != nil {
		t.Fatalf("read durable endpoint metadata: %v", err)
	}
	if endpointName != deviceName || endpointPlacement == nil || *endpointPlacement != placement || endpointVariant != "test" {
		t.Fatalf("durable endpoint metadata = %q/%v, want %q/%q", endpointName, endpointPlacement, deviceName, placement)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET endpoint_update_variant = 'production' WHERE id = $1`, issued.Receipt.DeviceID); err == nil {
		t.Fatal("application role changed an enrolled endpoint's immutable update variant")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET endpoint_update_variant = 'production' WHERE id = $1`, claimID); err == nil {
		t.Fatal("application role changed an enrollment claim's immutable update variant")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET status = 'expired', proposed_name = '[retention-redacted]', proposed_placement = NULL WHERE id = $1`, claimID); err != nil {
		t.Fatalf("scrub transient enrollment metadata: %v", err)
	}
	issuedJSON, err := json.Marshal(issued.Receipt)
	if err != nil {
		t.Fatalf("marshal issued receipt: %v", err)
	}

	replayed, err := service.Complete(ctx, request, unexpectedVerifier{t: t})
	if err != nil {
		t.Fatalf("replayed completion: %v", err)
	}
	replayedJSON, err := json.Marshal(replayed.Receipt)
	if err != nil {
		t.Fatalf("marshal replayed receipt: %v", err)
	}
	if !bytes.Equal(replayedJSON, issuedJSON) {
		t.Fatalf("replayed receipt JSON = %s, want issued receipt JSON %s", replayedJSON, issuedJSON)
	}
	var persisted map[string]any
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT receipt FROM device_authority_receipts WHERE idempotency_digest = $1`, request.IdempotencyDigest).Scan(&persisted); err != nil {
		t.Fatalf("read persisted receipt: %v", err)
	}
	if persisted["instanceId"] != storedInstanceID || persisted["deviceName"] != deviceName || persisted["placement"] != placement {
		t.Fatalf("persisted receipt projection = %#v, want instance ID and approved device details", persisted)
	}
}

func TestConcreteV2ProofFailureRollsBackClaimAndChallenge(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	claimID, secretDigest, _ := seedPendingClaim(ctx, t, harness)
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return endpoint.VerifyPendingClaimProof(ctx, tx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest}, endpoint.NewDeviceAuthV2Verifier(endpoint.CompactProofSubmission{}))
	})
	if !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("bad concrete proof = %v, want unavailable", err)
	}
	assertClaimStatus(ctx, t, harness, claimID, "pending")
	var pending bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status = 'pending' AND consumed_at IS NULL FROM device_authentication_challenges WHERE device_id = (SELECT reserved_device_id FROM device_enrollment_claims WHERE id = $1)`, claimID).Scan(&pending); err != nil {
		t.Fatalf("read challenge rollback: %v", err)
	}
	if !pending {
		t.Fatal("rejected concrete proof consumed its challenge")
	}
}

func TestClaimProofSamplesPostgresTimeAfterAuthorityLocks(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	claimID, secretDigest, _ := seedPendingClaim(ctx, t, harness)
	// The application role may not move a challenge's expiry.
	if _, err := harness.MigrationPool().Exec(ctx, `
		WITH updated_claim AS (
		  UPDATE device_enrollment_claims
		  SET expires_at = clock_timestamp() + interval '1 second'
		  WHERE id = $1
		  RETURNING reserved_device_id
		)
		UPDATE device_authentication_challenges
		SET expires_at = clock_timestamp() + interval '1 second'
		FROM updated_claim
		WHERE device_authentication_challenges.device_id = updated_claim.reserved_device_id`, claimID); err != nil {
		t.Fatalf("set near-term proof authority expiry: %v", err)
	}
	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin authority blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, `
		SELECT claim.id
		FROM device_enrollment_claims AS claim
		JOIN device_authentication_challenges AS challenge
		  ON challenge.device_id = claim.reserved_device_id
		 AND challenge.key_id = claim.reserved_key_id
		WHERE claim.id = $1
		FOR UPDATE OF claim, challenge`, claimID); err != nil {
		t.Fatalf("lock proof authority: %v", err)
	}

	backend := make(chan int32, 1)
	result := make(chan error, 1)
	go func() {
		result <- store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var pid int32
			if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				return err
			}
			backend <- pid
			return endpoint.VerifyPendingClaimProof(ctx, tx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
		})
	}()
	pid := <-backend
	waitForBackendLock(ctx, t, harness, pid)
	waitForClaimExpiry(ctx, t, harness, claimID)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("release authority blocker: %v", err)
	}
	if err := <-result; !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("proof crossing authority expiry = %v, want generic unavailable", err)
	}
	assertClaimStatus(ctx, t, harness, claimID, "pending")
}

func TestApprovalAuditFailureRollsBackAndConcurrentReplayHasOneWinner(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, _, _ := seedProofVerifiedClaim(ctx, t, harness)

	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := endpoint.ApproveProofVerifiedClaim(ctx, tx, endpoint.ApprovalRequest{
			OwnerUserID: ownerID, SessionID: sessionID, ClaimID: claimID,
			IdempotencyDigest: []byte("failed-approval"), RequestFingerprint: []byte("failed-request"), Decision: "approved",
		}, rejectedAuditAppender{})
		return err
	}); !errors.Is(err, endpoint.ErrApprovalUnavailable) {
		t.Fatalf("approval audit failure = %v, want generic unavailable", err)
	}
	assertClaimStatus(ctx, t, harness, claimID, "proof_verified")
	var approvals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_enrollment_approvals WHERE claim_id = $1`, claimID).Scan(&approvals); err != nil {
		t.Fatalf("read rolled-back approval: %v", err)
	}
	if approvals != 0 {
		t.Fatalf("approval escaped failed audit transaction: %d rows", approvals)
	}

	start := make(chan struct{})
	errs := make(chan error, 2)
	var workers sync.WaitGroup
	for _, idempotencyDigest := range [][]byte{[]byte("approval-one"), []byte("approval-two")} {
		workers.Add(1)
		go func(idempotencyDigest []byte) {
			defer workers.Done()
			<-start
			errs <- store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				_, err := endpoint.ApproveProofVerifiedClaim(ctx, tx, endpoint.ApprovalRequest{
					OwnerUserID: ownerID, SessionID: sessionID, ClaimID: claimID,
					IdempotencyDigest: idempotencyDigest, RequestFingerprint: []byte("concurrent-request"), Decision: "approved",
				}, audit.NewPostgresAppender())
				return err
			})
		}(idempotencyDigest)
	}
	close(start)
	workers.Wait()
	close(errs)
	var winners, replays int
	for err := range errs {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, endpoint.ErrApprovalUnavailable):
			replays++
		default:
			t.Fatalf("concurrent approval error = %v", err)
		}
	}
	if winners != 1 || replays != 1 {
		t.Fatalf("concurrent approval outcomes winners=%d replays=%d, want one each", winners, replays)
	}
}

// Enrolment approval is routine (#1550): an Owner whose sign-in proof is
// older than the freshness window still approves on the normal signed-in
// session. Invalid authority (scope, role, idle or absolute expiry) refuses.
func TestApprovalRejectsStaleAndInvalidAuthority(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, _, _ := seedProofVerifiedClaim(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, sessionID, int64(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds)+1); err != nil {
		t.Fatalf("make Owner session non-fresh: %v", err)
	}
	request := endpoint.ApprovalRequest{
		OwnerUserID: ownerID, SessionID: sessionID, ClaimID: claimID,
		IdempotencyDigest: []byte("non-fresh-approval"), RequestFingerprint: []byte("non-fresh-request"), Decision: "approved",
	}
	if _, err := runApproval(ctx, harness, request); err != nil {
		t.Fatalf("Owner approval after the freshness window = %v, want approved", err)
	}
	assertClaimStatus(ctx, t, harness, claimID, "approved")

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, ownerID); err != nil {
		t.Fatal(err)
	}
	request.ClaimID, _, _ = seedProofVerifiedClaim(ctx, t, harness)
	request.IdempotencyDigest, request.RequestFingerprint = []byte("admin-approval"), []byte("admin-request")
	if _, err := runApproval(ctx, harness, request); err != nil {
		t.Fatalf("Admin approval: %v", err)
	}
	assertClaimStatus(ctx, t, harness, request.ClaimID, "approved")

	tests := []struct {
		name   string
		mutate string
	}{
		{name: "recovery scope", mutate: `UPDATE sessions SET scope = 'recovery', oidc_identity_id = NULL WHERE id = $1`},
		{name: "wrong role", mutate: `UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`},
		{name: "idle expired", mutate: `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`},
		{name: "absolute expired", mutate: `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '2 seconds', absolute_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidateOwnerID, candidateSessionID := seedOwnerSession(ctx, t, harness)
			candidateClaimID, _, _ := seedProofVerifiedClaim(ctx, t, harness)
			targetID := candidateSessionID
			if test.name == "wrong role" {
				targetID = candidateOwnerID
			}
			if _, err := harness.ApplicationPool().Exec(ctx, test.mutate, targetID); err != nil {
				t.Fatalf("mutate approval authority: %v", err)
			}
			_, err := runApproval(ctx, harness, endpoint.ApprovalRequest{
				OwnerUserID: candidateOwnerID, SessionID: candidateSessionID, ClaimID: candidateClaimID,
				IdempotencyDigest: []byte(test.name), RequestFingerprint: []byte("invalid-authority"), Decision: "approved",
			})
			if !errors.Is(err, endpoint.ErrApprovalUnavailable) {
				t.Fatalf("invalid approval authority = %v, want generic unavailable", err)
			}
			assertClaimStatus(ctx, t, harness, candidateClaimID, "proof_verified")
		})
	}
}

func TestApprovalExactReplayReturnsReceiptWithoutDuplicateEffectsAndMismatchConflicts(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, _, _ := seedProofVerifiedClaim(ctx, t, harness)
	request := endpoint.ApprovalRequest{OwnerUserID: ownerID, SessionID: sessionID, ClaimID: claimID, IdempotencyDigest: []byte("exact-approval"), RequestFingerprint: []byte("exact-request"), Decision: "approved"}
	approve := func(request endpoint.ApprovalRequest) (endpoint.ApprovalReceipt, error) {
		var receipt endpoint.ApprovalReceipt
		err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			receipt, err = endpoint.ApproveProofVerifiedClaim(ctx, tx, request, audit.NewPostgresAppender())
			return err
		})
		return receipt, err
	}
	first, err := approve(request)
	if err != nil {
		t.Fatalf("first approval: %v", err)
	}
	replay, err := approve(request)
	if err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if replay != first {
		t.Fatalf("replay receipt = %#v, want %#v", replay, first)
	}
	changed := request
	changed.RequestFingerprint = []byte("changed-request")
	if _, err := approve(changed); !errors.Is(err, endpoint.ErrApprovalConflict) {
		t.Fatalf("changed replay = %v, want conflict", err)
	}
	var approvals, audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_enrollment_approvals), (SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.approved'), (SELECT count(*) FROM outbox_events)`).Scan(&approvals, &audits, &outbox); err != nil {
		t.Fatalf("count replay effects: %v", err)
	}
	if approvals != 1 || audits != 1 || outbox != 1 {
		t.Fatalf("replay effects approvals=%d audits=%d outbox=%d", approvals, audits, outbox)
	}
}

func TestConcurrentCompletionIssuesOneTokenAndReplaysWithoutReissue(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, sessionID, claimID, locatorDigest)
	seedConsumptionChallenge(ctx, t, harness, claimID)

	service := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), enrollmentPolicyRecorder{epoch: 1})
	request := completionRequest(claimID, secretDigest, []byte("concurrent-completion"))
	start := make(chan struct{})
	type outcome struct {
		result endpoint.ClaimCompletionResult
		err    error
	}
	outcomes := make(chan outcome, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			result, err := service.Complete(ctx, request, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
			outcomes <- outcome{result: result, err: err}
		}()
	}
	close(start)
	workers.Wait()
	close(outcomes)
	var issued, replayed int
	var committedReceipt *endpoint.EnrollmentReceipt
	for outcome := range outcomes {
		if outcome.err != nil {
			t.Fatalf("concurrent completion error = %v", outcome.err)
		}
		switch outcome.result.CredentialState {
		case endpoint.CredentialIssued:
			issued++
			if outcome.result.SessionToken == "" {
				t.Fatal("winning completion did not return its token")
			}
			receipt := outcome.result.Receipt
			committedReceipt = &receipt
		case endpoint.CredentialNotReissued:
			replayed++
			if outcome.result.SessionToken != "" {
				t.Fatal("completion replay reissued a token")
			}
		default:
			t.Fatalf("unexpected completion state %q", outcome.result.CredentialState)
		}
		if outcome.result.Receipt.DeviceAuthorityVersion <= 0 || outcome.result.Receipt.ExpectedPolicyKeyEpoch == nil || *outcome.result.Receipt.ExpectedPolicyKeyEpoch != 1 {
			t.Fatalf("concurrent completion policy epoch drifted: %#v", outcome.result.Receipt)
		}
	}
	if committedReceipt == nil {
		t.Fatal("concurrent completion produced no committed receipt")
	}
	replayedResult, err := service.Complete(ctx, request, unexpectedVerifier{t: t})
	if err != nil || !reflect.DeepEqual(replayedResult.Receipt, *committedReceipt) {
		t.Fatalf("post-race replay receipt=%#v err=%v, want %#v", replayedResult.Receipt, err, *committedReceipt)
	}
	var sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_sessions`).Scan(&sessions); err != nil {
		t.Fatalf("count concurrent completion sessions: %v", err)
	}
	if issued != 1 || replayed != 1 || sessions != 1 {
		t.Fatalf("completion outcomes issued=%d replayed=%d sessions=%d, want 1/1/1", issued, replayed, sessions)
	}
}

func TestCompletionPersistenceFailureRollsBackAndReturnsNoToken(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, sessionID, claimID, locatorDigest)
	seedConsumptionChallenge(ctx, t, harness, claimID)
	token := bytes.Repeat([]byte{10}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	tokenDigest := sha256.Sum256(token)
	seedActiveSessionWithTokenDigest(ctx, t, harness, tokenDigest[:])

	randomSource := bytes.NewReader(append(make([]byte, 16), token...))
	service := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), randomSource)
	result, err := service.Complete(ctx, completionRequest(claimID, secretDigest, []byte("failed-completion")), acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) { // A fault, not a refusal of the claim (#4812).
		t.Fatalf("completion persistence failure = %v, want a fault and no refusal", err)
	}
	if result.SessionToken != "" {
		t.Fatal("failed completion returned a session token")
	}
	assertClaimStatus(ctx, t, harness, claimID, "approved")
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authority_receipts`).Scan(&receipts); err != nil {
		t.Fatalf("count authority receipts: %v", err)
	}
	if receipts != 0 {
		t.Fatalf("failed completion persisted %d receipt(s)", receipts)
	}
	var endpoints, keys, sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_endpoints), (SELECT count(*) FROM device_keys), (SELECT count(*) FROM device_sessions)`).Scan(&endpoints, &keys, &sessions); err != nil {
		t.Fatalf("count completion rollback rows: %v", err)
	}
	if endpoints != 1 || keys != 1 || sessions != 1 {
		t.Fatalf("completion rows escaped persistence failure endpoints=%d keys=%d sessions=%d, want only the seeded collision hierarchy", endpoints, keys, sessions)
	}
}

func TestCompletionPolicyBootstrapFailureRollsBackEnrollment(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, sessionID, claimID, locatorDigest)
	seedConsumptionChallenge(ctx, t, harness, claimID)

	recorder := enrollmentPolicyRecorder{epoch: 1, record: func(context.Context, pgx.Tx, string, string, string, endpoint.EnrollmentPolicyCommitment) (endpoint.EnrollmentPolicyCommitment, error) {
		return endpoint.EnrollmentPolicyCommitment{}, errors.New("policy bootstrap unavailable")
	}}
	service := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), recorder)
	result, err := service.Complete(ctx, completionRequest(claimID, secretDigest, []byte("policy-bootstrap-failure")), acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) { // A fault, not a refusal of the claim (#4812).
		t.Fatalf("completion policy bootstrap failure = %v, want a fault and no refusal", err)
	}
	if result.SessionToken != "" {
		t.Fatal("failed completion returned a session token")
	}
	assertClaimStatus(ctx, t, harness, claimID, "approved")
	var endpoints, keys, sessions, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_endpoints), (SELECT count(*) FROM device_keys), (SELECT count(*) FROM device_sessions), (SELECT count(*) FROM device_authority_receipts)`).Scan(&endpoints, &keys, &sessions, &receipts); err != nil {
		t.Fatalf("count completion rollback rows: %v", err)
	}
	var pending int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM managed_script_readiness`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("policy bootstrap failure left %d readiness rows: %v", pending, err)
	}
	if endpoints != 0 || keys != 0 || sessions != 0 || receipts != 0 {
		t.Fatalf("policy bootstrap failure escaped transaction endpoints=%d keys=%d sessions=%d receipts=%d", endpoints, keys, sessions, receipts)
	}
}

func TestSessionRejectsKeyFromAnotherManagedEndpoint(t *testing.T) {
	t.Parallel()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	firstEndpoint, secondEndpoint, secondKey, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'First test endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew'), ($2, 'Second test endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, firstEndpoint, secondEndpoint); err != nil {
		t.Fatalf("seed managed endpoints: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, secondKey, secondEndpoint, []byte("public-key")); err != nil {
		t.Fatalf("seed endpoints and key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeID, firstEndpoint, secondKey, []byte("challenge"), []byte("body")); err != nil {
		t.Fatalf("seed cross-endpoint challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, uuid.NewString(), firstEndpoint, secondKey, challengeID, fixedDigest(7)); err == nil {
		t.Fatal("database accepted a session paired with a key from another managed endpoint")
	}
}

var endpointSchema = sync.OnceValues(dbschema.Source)

func startEndpointSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := endpointSchema()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedOwnerSession(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	var ownerID, sessionID string
	tokenDigest := sha256.Sum256([]byte(uuid.NewString()))
	csrfDigest := sha256.Sum256([]byte(uuid.NewString()))
	if err := harness.ApplicationPool().QueryRow(ctx, `
		WITH person AS (INSERT INTO users(state,created_at) VALUES ('active',clock_timestamp()) RETURNING id), owner_record AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id
		)
		INSERT INTO sessions (user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		SELECT owner_record.id, 'general', $1, $2, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour'
		FROM owner_record
		RETURNING user_id, id`, tokenDigest[:], csrfDigest[:]).Scan(&ownerID, &sessionID); err != nil {
		t.Fatalf("seed active Owner session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return ownerID, sessionID
}

func runApproval(ctx context.Context, harness *testdb.Harness, request endpoint.ApprovalRequest) (endpoint.ApprovalReceipt, error) {
	var receipt endpoint.ApprovalReceipt
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		receipt, err = endpoint.ApproveProofVerifiedClaim(ctx, tx, request, audit.NewPostgresAppender())
		return err
	})
	return receipt, err
}

func seedPendingClaim(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, []byte, []byte) {
	t.Helper()
	claimID, deviceID, keyID, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	secretDigest, locatorDigest := []byte("claim-secret"), []byte("claim-locator")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'test endpoint', 'test', $8, 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`, claimID, deviceID, keyID, secretDigest, locatorDigest, []byte("public-key"), []byte("fingerprint"), enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
		t.Fatalf("seed pending claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'preapproval', 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`, challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatalf("seed pending claim: %v", err)
	}
	return claimID, secretDigest, locatorDigest
}

func fixedDigest(value byte) []byte { return bytes.Repeat([]byte{value}, sha256.Size) }

func completionRequest(claimID string, secretDigest, idempotencyDigest []byte) endpoint.ClaimCompletionRequest {
	return endpoint.ClaimCompletionRequest{
		ClaimID:           claimID,
		SecretDigest:      endpoint.ClaimSecretDigest(secretDigest),
		IdempotencyDigest: endpoint.IdempotencyDigest(idempotencyDigest),
		UnsignedBody:      []byte(`{"operation":"complete"}`),
	}
}

func assertActiveCompletionHierarchy(ctx context.Context, t *testing.T, harness *testdb.Harness, sessionID string) {
	t.Helper()
	var endpoints, keys, sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE endpoint.status = 'active'), count(*) FILTER (WHERE key.status = 'active'), count(*) FILTER (WHERE session.status = 'active')
		FROM managed_endpoints AS endpoint
		JOIN device_keys AS key ON key.device_id = endpoint.id
		JOIN device_sessions AS session ON session.device_id = endpoint.id AND session.key_id = key.id
		WHERE session.id = $1`, sessionID).Scan(&endpoints, &keys, &sessions); err != nil {
		t.Fatalf("read active completion hierarchy: %v", err)
	}
	if endpoints != 1 || keys != 1 || sessions != 1 {
		t.Fatalf("active completion hierarchy endpoints=%d keys=%d sessions=%d, want one each", endpoints, keys, sessions)
	}
}

func seedProofVerifiedClaim(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, []byte, []byte) {
	t.Helper()
	claimID, secretDigest, locatorDigest := seedPendingClaim(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET status = 'proof_verified', key_possession_verified_at = clock_timestamp() WHERE id = $1`, claimID); err != nil {
		t.Fatalf("mark proof-verified claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'consumed', consumed_at = clock_timestamp() WHERE device_id = (SELECT reserved_device_id FROM device_enrollment_claims WHERE id = $1)`, claimID); err != nil {
		t.Fatalf("consume preapproval challenge: %v", err)
	}
	return claimID, secretDigest, locatorDigest
}

func approveClaim(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, sessionID, claimID string, _ []byte) {
	t.Helper()
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := endpoint.ApproveProofVerifiedClaim(ctx, tx, endpoint.ApprovalRequest{OwnerUserID: ownerID, SessionID: sessionID, ClaimID: claimID, IdempotencyDigest: []byte("test-approval-" + claimID), RequestFingerprint: []byte("test-request-" + claimID), Decision: "approved"}, audit.NewPostgresAppender())
		return err
	}); err != nil {
		t.Fatalf("approve proof-verified claim: %v", err)
	}
}

func seedActiveSessionWithTokenDigest(ctx context.Context, t *testing.T, harness *testdb.Harness, tokenDigest []byte) {
	t.Helper()
	endpointID, keyID, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, 'Test endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, endpointID); err != nil {
		t.Fatalf("seed collision endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, endpointID, []byte("collision-key")); err != nil {
		t.Fatalf("seed collision key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeID, endpointID, keyID, []byte("collision-challenge"), []byte("collision-body")); err != nil {
		t.Fatalf("seed collision challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, uuid.NewString(), endpointID, keyID, challengeID, tokenDigest); err != nil {
		t.Fatalf("seed collision session: %v", err)
	}
}

func seedConsumptionChallenge(ctx context.Context, t *testing.T, harness *testdb.Harness, claimID string) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, platform, homebrew_prefix, purpose, status, issued_at, expires_at)
		SELECT $2, reserved_device_id, reserved_key_id, $3, $4, 'macos', '/opt/homebrew', 'claim-consumption', 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour'
		FROM device_enrollment_claims WHERE id = $1`, claimID, uuid.NewString(), []byte("consumption-challenge"), []byte("consumption-body")); err != nil {
		t.Fatalf("seed consumption challenge: %v", err)
	}
}

func assertClaimStatus(ctx context.Context, t *testing.T, harness *testdb.Harness, claimID, want string) {
	t.Helper()
	var status string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&status); err != nil {
		t.Fatalf("read claim status: %v", err)
	}
	if status != want {
		t.Fatalf("claim status = %q, want %q", status, want)
	}
}

func waitForBackendLock(ctx context.Context, t *testing.T, harness *testdb.Harness, pid int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT COALESCE(wait_event_type = 'Lock', false) FROM pg_stat_activity WHERE pid = $1`, pid).Scan(&waiting); err != nil {
			t.Fatalf("read proof backend state: %v", err)
		}
		if waiting {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("proof backend did not wait for the authority lock")
}

func waitForClaimExpiry(ctx context.Context, t *testing.T, harness *testdb.Harness, claimID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var expired bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp() >= expires_at FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&expired); err != nil {
			t.Fatalf("read proof authority expiry: %v", err)
		}
		if expired {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("proof authority did not reach expiry")
}
