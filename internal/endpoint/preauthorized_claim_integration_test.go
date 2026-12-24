package endpoint_test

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
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func transactionClockAt(now time.Time) endpoint.TransactionClock {
	return func(_ context.Context, tx pgx.Tx) (time.Time, error) {
		if tx == nil {
			return time.Time{}, errors.New("transaction is required")
		}
		return now.UTC(), nil
	}
}

func TestPreauthorizedRuntimeAuthorizationClockBoundaries(t *testing.T) {
	t.Parallel()
	t.Run("initiate exact fit and one microsecond over", func(t *testing.T) {
		fixture, _, prepareService, authorizations := newPreparedLifecycleEnvironment(t, 2)
		ctx := context.Background()
		exact := lifecycleCoordinate(t, authorizations[0])
		over := lifecycleCoordinate(t, authorizations[1])
		var now time.Time
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		reservationLifetime := time.Duration(deviceauthv2.DeviceAuthenticationV2PreauthorizationReservationLifetimeSeconds) * time.Second
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET expires_at=$2 WHERE id=$1`, exact.authorization.ID, now.Add(reservationLifetime)); err != nil {
			t.Fatal(err)
		}
		clocked := prepareService.WithTransactionClockForTest(transactionClockAt(now))
		exactClaim := initiateLifecycleClaim(t, clocked, exact)
		var storedClaimExpiry, storedChallengeExpiry time.Time
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT claim.expires_at,challenge.expires_at FROM device_enrollment_claims AS claim JOIN device_authentication_challenges AS challenge ON challenge.device_id=claim.reserved_device_id AND challenge.key_id=claim.reserved_key_id AND challenge.purpose='preapproval' WHERE claim.id=$1`, exactClaim.Message["claimId"].(string)).Scan(&storedClaimExpiry, &storedChallengeExpiry); err != nil {
			t.Fatal(err)
		}
		if !storedClaimExpiry.Equal(now.Add(reservationLifetime)) || !storedChallengeExpiry.Equal(storedClaimExpiry) {
			t.Fatalf("exact-fit persisted expiry claim=%s challenge=%s want=%s", storedClaimExpiry, storedChallengeExpiry, now.Add(reservationLifetime))
		}
		replay, err := prepareService.WithTransactionClockForTest(transactionClockAt(now.Add(time.Microsecond))).InitiatePreauthorized(ctx, endpoint.PreauthorizedClaimInitiationInput{EndpointUpdateVariant: "test", ProposedName: "postgres-lock-regression", PublicKey: base64.RawURLEncoding.EncodeToString(exact.publicKey), PreAuthorization: exact.authorization.Capability})
		if err != nil || replay.Created || !reflect.DeepEqual(replay.Message, exactClaim.Message) {
			t.Fatalf("live replay after fit window = %#v, %v", replay, err)
		}

		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET expires_at=$2 WHERE id=$1`, over.authorization.ID, now.Add(reservationLifetime-time.Microsecond)); err != nil {
			t.Fatal(err)
		}
		before := lifecycleVersions(t, fixture)
		_, err = clocked.InitiatePreauthorized(ctx, endpoint.PreauthorizedClaimInitiationInput{EndpointUpdateVariant: "test", ProposedName: "postgres-lock-regression", PublicKey: base64.RawURLEncoding.EncodeToString(over.publicKey), PreAuthorization: over.authorization.Capability})
		if !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
			t.Fatalf("one-microsecond-over initiation error=%v", err)
		}
		if after := lifecycleVersions(t, fixture); !reflect.DeepEqual(before, after) {
			t.Fatalf("one-microsecond-over initiation left effects\nbefore=%#v\nafter=%#v", before, after)
		}
	})

	t.Run("issue and first completion immediately before and at expiry", func(t *testing.T) {
		fixture, _, prepareService, authorizations := newPreparedLifecycleEnvironment(t, 4)
		ctx := context.Background()
		claims := make([]endpoint.PreauthorizedClaimInitiationResult, len(authorizations))
		digests := make([][]byte, len(authorizations))
		for index := range authorizations {
			coordinate := lifecycleCoordinate(t, authorizations[index])
			claims[index] = initiateLifecycleClaim(t, prepareService, coordinate)
			digests[index] = consumeLifecycleClaimProof(t, fixture, claims[index])
		}
		var databaseNow time.Time
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
			t.Fatal(err)
		}
		boundary := databaseNow.Add(time.Minute)
		clock := transactionClockAt(boundary)
		setLiveBoundary := func(index int, authorizationExpiry time.Time) {
			t.Helper()
			claimID := claims[index].Message["claimId"].(string)
			if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET expires_at=$2 WHERE id=$1`, authorizations[index].ID, authorizationExpiry); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE device_enrollment_claims SET expires_at=$2 WHERE id=$1`, claimID, boundary.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE device_authentication_challenges SET expires_at=$2 WHERE device_id=(SELECT reserved_device_id FROM device_enrollment_claims WHERE id=$1) AND key_id=(SELECT reserved_key_id FROM device_enrollment_claims WHERE id=$1)`, claimID, boundary.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		issueRequest := func(index int) endpoint.ClaimConsumptionChallengeRequest {
			return endpoint.ClaimConsumptionChallengeRequest{ClaimID: claims[index].Message["claimId"].(string), SecretDigest: digests[index], UnsignedBody: platformPrefixProposalBody()}
		}
		policy := testEnrollmentPolicyRecorder()
		setLiveBoundary(0, boundary.Add(time.Microsecond))
		if _, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).WithTransactionClockForTest(clock).Issue(ctx, issueRequest(0)); err != nil {
			t.Fatalf("Issue immediately before authorization expiry: %v", err)
		}
		setLiveBoundary(1, boundary)
		beforeIssue := preauthorizedBoundaryVersions(t, fixture)
		if _, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).WithTransactionClockForTest(clock).Issue(ctx, issueRequest(1)); !errors.Is(err, endpoint.ErrClaimUnavailable) {
			t.Fatalf("Issue at authorization expiry error=%v", err)
		}
		if after := preauthorizedBoundaryVersions(t, fixture); !reflect.DeepEqual(beforeIssue, after) {
			t.Fatalf("Issue at authorization expiry left effects\nbefore=%#v\nafter=%#v", beforeIssue, after)
		}

		completionChallenges := make([]endpoint.ClaimConsumptionChallenge, 2)
		for offset := range 2 {
			index := offset + 2
			var err error
			completionChallenges[offset], err = endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).Issue(ctx, issueRequest(index))
			if err != nil {
				t.Fatalf("seed completion challenge %d: %v", index, err)
			}
		}
		setLiveBoundary(2, boundary.Add(time.Microsecond))
		completionService := endpoint.NewClaimCompletionService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), policy).WithTransactionClockForTest(clock)
		if completed, err := completionService.Complete(ctx, completionRequest(claims[2].Message["claimId"].(string), digests[2], fixedDigest(0xa1)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: completionChallenges[0].DeviceAuthorityVersion, policyEpoch: completionChallenges[0].ExpectedPolicyKeyEpoch}); err != nil || completed.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("first Complete immediately before authorization expiry = %#v, %v", completed, err)
		}
		setLiveBoundary(3, boundary)
		beforeComplete := preauthorizedBoundaryVersions(t, fixture)
		if _, err := completionService.Complete(ctx, completionRequest(claims[3].Message["claimId"].(string), digests[3], fixedDigest(0xa3)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: completionChallenges[1].DeviceAuthorityVersion, policyEpoch: completionChallenges[1].ExpectedPolicyKeyEpoch}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
			t.Fatalf("first Complete at authorization expiry error=%v", err)
		}
		if after := preauthorizedBoundaryVersions(t, fixture); !reflect.DeepEqual(beforeComplete, after) {
			t.Fatalf("Complete at authorization expiry left effects\nbefore=%#v\nafter=%#v", beforeComplete, after)
		}
	})
}

func TestPreauthorizedClaimReplayAndProofCommitAreAtomic(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	ownerService, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := ownerService.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil || len(minted.Authorizations) != 1 {
		t.Fatalf("mint = %#v, %v", minted, err)
	}
	authorization := minted.Authorizations[0]
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	service, err := endpoint.NewPreauthorizedEnrollmentPrepareService(fixture.harness.ApplicationPool(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	input := endpoint.PreauthorizedClaimInitiationInput{EndpointUpdateVariant: "test", ProposedName: "preauthorized-<>&\u2028-mac", PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), PreAuthorization: authorization.Capability}
	first, err := service.InitiatePreauthorized(ctx, input)
	if err != nil || !first.Created {
		t.Fatalf("first initiation = %#v, %v", first, err)
	}
	encodedFirst, err := json.Marshal(first.Message)
	if err != nil {
		t.Fatalf("encode claim-created: %v", err)
	}
	decodedFirst, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2(encodedFirst)
	if err != nil || decodedFirst["messageType"] != "preauthorized-claim-created" {
		t.Fatalf("claim-created is not a valid protocol response: %v", err)
	}
	var originalClaimExpiry, originalChallengeExpiry time.Time
	var originalUseCount int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `
		SELECT claim.expires_at, challenge.expires_at,
		       (SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1)
		FROM preauthorized_enrollment_authorization_uses AS use_record
		JOIN device_enrollment_claims AS claim ON claim.id=use_record.claim_id
		JOIN device_authentication_challenges AS challenge ON challenge.device_id=claim.reserved_device_id AND challenge.key_id=claim.reserved_key_id AND challenge.purpose='preapproval'
		WHERE use_record.authorization_id=$1`, authorization.ID).Scan(&originalClaimExpiry, &originalChallengeExpiry, &originalUseCount); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET expires_at=$2 WHERE id=$1`, authorization.ID, originalClaimExpiry); err != nil {
		t.Fatal(err)
	}
	replay, err := service.InitiatePreauthorized(ctx, input)
	if err != nil || replay.Created {
		t.Fatalf("replay initiation = %#v, %v", replay, err)
	}
	firstJSON, _ := json.Marshal(first.Message)
	replayJSON, _ := json.Marshal(replay.Message)
	if !bytes.Equal(firstJSON, replayJSON) {
		t.Fatalf("claim replay differs\nfirst=%s\nreplay=%s", firstJSON, replayJSON)
	}
	var replayClaimExpiry, replayChallengeExpiry time.Time
	var replayUseCount int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `
		SELECT claim.expires_at, challenge.expires_at,
		       (SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1)
		FROM preauthorized_enrollment_authorization_uses AS use_record
		JOIN device_enrollment_claims AS claim ON claim.id=use_record.claim_id
		JOIN device_authentication_challenges AS challenge ON challenge.device_id=claim.reserved_device_id AND challenge.key_id=claim.reserved_key_id AND challenge.purpose='preapproval'
		WHERE use_record.authorization_id=$1`, authorization.ID).Scan(&replayClaimExpiry, &replayChallengeExpiry, &replayUseCount); err != nil {
		t.Fatal(err)
	}
	if originalUseCount != 1 || replayUseCount != 1 || !replayClaimExpiry.Equal(originalClaimExpiry) || !replayChallengeExpiry.Equal(originalChallengeExpiry) {
		t.Fatalf("live replay changed reservation uses=%d/%d claim=%s/%s challenge=%s/%s", originalUseCount, replayUseCount, originalClaimExpiry, replayClaimExpiry, originalChallengeExpiry, replayChallengeExpiry)
	}
	issuedAt := first.Message["issuedAt"].(json.Number)
	claimExpiresAt := first.Message["expiresAt"].(json.Number)
	challengeExpiresAt := first.Message["challengeExpiresAt"].(json.Number)
	issuedUnix, _ := issuedAt.Int64()
	claimExpiryUnix, _ := claimExpiresAt.Int64()
	challengeExpiryUnix, _ := challengeExpiresAt.Int64()
	if claimExpiryUnix-issuedUnix != int64(deviceauthv2.DeviceAuthenticationV2PreauthorizationReservationLifetimeSeconds) || challengeExpiryUnix-issuedUnix != int64(deviceauthv2.DeviceAuthenticationV2PreApprovalChallengeLifetimeSeconds) {
		t.Fatalf("claim/challenge lifetimes=%d/%d", claimExpiryUnix-issuedUnix, challengeExpiryUnix-issuedUnix)
	}
	if claimExpiryUnix != challengeExpiryUnix {
		t.Fatalf("preauthorized equal-expiry contract changed: claim=%d challenge=%d", claimExpiryUnix, challengeExpiryUnix)
	}
	projection := []byte(`{"authorizationUseId":"` + first.Message["authorizationUseId"].(string) + `","challengeId":"` + first.Message["challengeId"].(string) + `","claimId":"` + first.Message["claimId"].(string) + `","deviceId":"` + first.Message["deviceId"].(string) + `","endpointUpdateVariant":"test","keyId":"` + first.Message["keyId"].(string) + `","proposedDeviceName":"preauthorized-<>& -mac","publicKey":"` + input.PublicKey + `"}`)
	expectedBodyDigest := sha256.Sum256(append([]byte("brewmdm.pre-authorisation-proof-projection.v1\x00"), projection...))
	if got := decodedFirst["bodyDigest"].(string); got != base64.RawURLEncoding.EncodeToString(expectedBodyDigest[:]) {
		t.Fatalf("bodyDigest=%q, want RFC 8785 projection digest %q", got, base64.RawURLEncoding.EncodeToString(expectedBodyDigest[:]))
	}
	claimID := first.Message["claimId"].(string)
	claimSecret, err := base64.RawURLEncoding.DecodeString(first.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	secretDigest := sha256.Sum256(claimSecret)
	proofBody := []byte(`{"proof":"stable"}`)
	if err := store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		refused, verifyErr := endpoint.VerifyPendingClaimProofTransition(ctx, tx, endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secretDigest[:], UnsignedBody: proofBody}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
		if refused {
			t.Fatal("valid proof was terminally refused")
		}
		return verifyErr
	}); err != nil {
		t.Fatalf("proof commit: %v", err)
	}
	var authorizationState, useState, claimState, decision string
	var useCount, approvals, proofAudits, consumedAudits int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `
		SELECT auth_record.state,auth_record.use_count,use_record.state,claim.status,approval.decision,
		       (SELECT count(*) FROM device_enrollment_approvals WHERE claim_id=claim.id),
		       (SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events WHERE authorization_use_id=use_record.id AND event_type='key-possession-verified'),
		       (SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events WHERE authorization_use_id=use_record.id AND event_type='consumed')
		FROM preauthorized_enrollment_authorizations AS auth_record
		JOIN preauthorized_enrollment_authorization_uses AS use_record ON use_record.authorization_id=auth_record.id
		JOIN device_enrollment_claims AS claim ON claim.id=use_record.claim_id
		JOIN device_enrollment_approvals AS approval ON approval.claim_id=claim.id
		WHERE auth_record.id=$1`, authorization.ID).Scan(&authorizationState, &useCount, &useState, &claimState, &decision, &approvals, &proofAudits, &consumedAudits); err != nil {
		t.Fatal(err)
	}
	if authorizationState != "consumed" || useCount != 1 || useState != "consumed" || claimState != "approved" || decision != "approved" || approvals != 1 || proofAudits != 1 || consumedAudits != 1 {
		t.Fatalf("atomic proof state auth=%s/%d use=%s claim=%s decision=%s approvals=%d audits=%d/%d", authorizationState, useCount, useState, claimState, decision, approvals, proofAudits, consumedAudits)
	}
	// Approved protected-file claims cannot use the interactive handoff. The
	// refusal must leave their existing challenge and completion flow intact.
	readInteractiveSelection(t, fixture, claimID, claimSecret, "{}", false, 403)
	policyRecorder := testEnrollmentPolicyRecorder()
	challengeService := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policyRecorder, nil)
	challenge, err := challengeService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: secretDigest[:], UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatalf("issue completion challenge: %v", err)
	}
	completionService := endpoint.NewClaimCompletionService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), policyRecorder)
	completionInput := completionRequest(claimID, secretDigest[:], fixedDigest(47))
	completed, err := completionService.Complete(ctx, completionInput, floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("complete preauthorized enrollment = %#v, %v", completed, err)
	}
	replayed, err := completionService.Complete(ctx, completionInput, unexpectedVerifier{t: t})
	if err != nil || replayed.CredentialState != endpoint.CredentialNotReissued || !reflect.DeepEqual(replayed.Receipt, completed.Receipt) {
		t.Fatalf("completion replay = %#v, %v", replayed, err)
	}
	var targetRevision, currentRevision int64
	var placedEndpoint uuid.UUID
	var memberships int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT authorization_use.target_group_revision,authorization_use.endpoint_id,device_group.current_revision,
		(SELECT count(*) FROM device_group_memberships WHERE group_id=authorization_use.target_group_id AND revision=authorization_use.target_group_revision AND endpoint_id=authorization_use.endpoint_id)
		FROM preauthorized_enrollment_authorization_uses AS authorization_use
		JOIN device_groups AS device_group ON device_group.id=authorization_use.target_group_id
		WHERE authorization_use.authorization_id=$1`, authorization.ID).Scan(&targetRevision, &placedEndpoint, &currentRevision, &memberships); err != nil {
		t.Fatal(err)
	}
	if placedEndpoint.String() != completed.Receipt.DeviceID || targetRevision != currentRevision || memberships != 1 {
		t.Fatalf("frozen placement endpoint=%s receipt=%s revision=%d/%d memberships=%d", placedEndpoint, completed.Receipt.DeviceID, targetRevision, currentRevision, memberships)
	}
	if _, err := uuid.Parse(claimID); err != nil {
		t.Fatalf("claim id: %v", err)
	}
}

func TestPreauthorizedClaimMappingIsImmutable(t *testing.T) {
	t.Parallel()
	fixture, _, _, authorizations := newPreparedLifecycleEnvironment(t, 1)
	ctx := context.Background()
	coordinate := lifecycleCoordinate(t, authorizations[0])

	interactiveKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interactivePublicKey, err := interactiveKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	interactive, err := endpoint.NewClaimInitiationService(fixture.harness.ApplicationPool(), rand.Reader).Initiate(ctx, initiationInput(t, base64.RawURLEncoding.EncodeToString(interactivePublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base64.RawURLEncoding.DecodeString(interactive.ClaimSecret)
	if err != nil {
		t.Fatal(err)
	}
	secretDigest := sha256.Sum256(secret)

	blocker, err := fixture.harness.MigrationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if err := blocker.QueryRow(ctx, `SELECT id FROM device_enrollment_claims WHERE id=$1 FOR UPDATE`, interactive.ClaimID).Scan(new(uuid.UUID)); err != nil {
		t.Fatal(err)
	}

	pidReady := make(chan int32, 1)
	transitionDone := make(chan error, 1)
	go func() {
		transitionDone <- store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var pid int32
			if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				return err
			}
			pidReady <- pid
			_, err := endpoint.VerifyPendingClaimProofTransition(ctx, tx, endpoint.ClaimProofRequest{ClaimID: interactive.ClaimID, SecretDigest: secretDigest[:], UnsignedBody: []byte(`{"proof":"mapping-race"}`)}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
			return err
		})
	}()
	pid := <-pidReady
	waitForBackendLock(ctx, t, fixture.harness, pid)
	if _, err := blocker.Exec(ctx, `INSERT INTO preauthorized_enrollment_authorization_uses(id,authorization_id,claim_id,device_id,key_id,target_group_id,state,reserved_at) VALUES($1,$2,$3,$4,$5,$6,'reserved',clock_timestamp())`, uuid.New(), coordinate.authorization.ID, interactive.ClaimID, interactive.DeviceID, interactive.KeyID, fixture.groupID); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-transitionDone; !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("mapping inserted between pre-read and claim lock produced %v", err)
	}
}

func TestPreauthorizedConcurrentCompletionAndRevokeSerializeInBothOrders(t *testing.T) {
	t.Parallel()
	for _, revokeFirst := range []bool{false, true} {
		name := "completion-first"
		if revokeFirst {
			name = "revoke-first"
		}
		t.Run(name, func(t *testing.T) {
			fixture, owner, prepareService, authorizations := newPreparedLifecycleEnvironment(t, 1)
			ctx := context.Background()
			coordinate := lifecycleCoordinate(t, authorizations[0])
			claim := initiateLifecycleClaim(t, prepareService, coordinate)
			secretDigest := consumeLifecycleClaimProof(t, fixture, claim)
			policy := testEnrollmentPolicyRecorder()
			challenge, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claim.Message["claimId"].(string), SecretDigest: secretDigest, UnsignedBody: platformPrefixProposalBody()})
			if err != nil {
				t.Fatal(err)
			}
			blocker, err := fixture.harness.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			var blockerPID int32
			if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
				t.Fatal(err)
			}
			if err := blocker.QueryRow(ctx, `SELECT id FROM preauthorized_enrollment_authorizations WHERE id=$1 FOR UPDATE`, coordinate.authorization.ID).Scan(new(uuid.UUID)); err != nil {
				t.Fatal(err)
			}
			completionDone, revokeDone := make(chan error, 1), make(chan error, 1)
			startCompletion := func() {
				go func() {
					_, completeErr := endpoint.NewClaimCompletionService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(claim.Message["claimId"].(string), secretDigest, fixedDigest(0xe2)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
					completionDone <- completeErr
				}()
			}
			startRevoke := func() {
				go func() {
					_, revokeErr := owner.Revoke(ctx, fixture.session, coordinate.authorization.ID)
					revokeDone <- revokeErr
				}()
			}
			if revokeFirst {
				startRevoke()
				firstWaiters := waitForPreauthorizedLockWaiters(ctx, t, fixture, blockerPID, coordinate.authorization.ID, 1)
				startCompletion()
				allWaiters := waitForPreauthorizedLockWaiters(ctx, t, fixture, blockerPID, coordinate.authorization.ID, 2)
				assertPreauthorizedWorkerPIDs(t, firstWaiters, allWaiters)
			} else {
				startCompletion()
				firstWaiters := waitForPreauthorizedLockWaiters(ctx, t, fixture, blockerPID, coordinate.authorization.ID, 1)
				startRevoke()
				allWaiters := waitForPreauthorizedLockWaiters(ctx, t, fixture, blockerPID, coordinate.authorization.ID, 2)
				assertPreauthorizedWorkerPIDs(t, firstWaiters, allWaiters)
			}
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var completionErr, revokeErr error
			for completed := 0; completed < 2; completed++ {
				select {
				case completionErr = <-completionDone:
				case revokeErr = <-revokeDone:
				case <-time.After(10 * time.Second):
					t.Fatal("completion and revoke did not serialize")
				}
			}
			// The proof already spent the one-use token, so a revoke in either
			// order conflicts and the admitted Mac finishes.
			if completionErr != nil || !errors.Is(revokeErr, endpoint.ErrPreauthorizedEnrollmentConflict) {
				t.Fatalf("completion=%v revoke=%v, want success and conflict", completionErr, revokeErr)
			}
			var state string
			if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM preauthorized_enrollment_authorizations WHERE id=$1`, coordinate.authorization.ID).Scan(&state); err != nil || state != "consumed" {
				t.Fatalf("authorization state=%s err=%v, want consumed", state, err)
			}
		})
	}
}

type preauthorizedLockWaiter struct {
	pid            int32
	query          string
	blockers       []int32
	waitEventType  string
	targetRelation bool
}

func waitForPreauthorizedLockWaiters(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture, blockerPID int32, authorizationID string, want int) []preauthorizedLockWaiter {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last []preauthorizedLockWaiter
	for time.Now().Before(deadline) {
		rows, err := fixture.harness.AdminPool().Query(ctx, `WITH RECURSIVE blocked(pid) AS (
			SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
			UNION
			SELECT activity.pid FROM pg_stat_activity AS activity JOIN blocked ON blocked.pid=ANY(pg_blocking_pids(activity.pid))
		), target AS (
			SELECT tableoid AS relation
			FROM preauthorized_enrollment_authorizations WHERE id=$2
		)
		SELECT activity.pid,activity.query,pg_blocking_pids(activity.pid),COALESCE(activity.wait_event_type,''),
		       EXISTS(SELECT 1 FROM pg_locks AS lock_record CROSS JOIN target
		              WHERE lock_record.pid=activity.pid AND lock_record.locktype='relation'
		                AND lock_record.relation=target.relation AND lock_record.granted)
		FROM pg_stat_activity AS activity JOIN blocked USING(pid)
		ORDER BY activity.pid`, blockerPID, authorizationID)
		if err != nil {
			t.Fatal(err)
		}
		waiters := make([]preauthorizedLockWaiter, 0, want)
		valid := true
		for rows.Next() {
			var waiter preauthorizedLockWaiter
			if err := rows.Scan(&waiter.pid, &waiter.query, &waiter.blockers, &waiter.waitEventType, &waiter.targetRelation); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if waiter.waitEventType != "Lock" || !waiter.targetRelation || !strings.Contains(waiter.query, "preauthorized_enrollment_authorizations") {
				valid = false
			}
			waiters = append(waiters, waiter)
		}
		rows.Close()
		last = waiters
		if len(waiters) == want && valid && preauthorizedWaitChainsReach(waiters, blockerPID) {
			return waiters
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("blocker backend %d did not have exactly %d workers waiting on authorization %s's tuple; last=%#v", blockerPID, want, authorizationID, last)
	return nil
}

func preauthorizedWaitChainsReach(waiters []preauthorizedLockWaiter, blockerPID int32) bool {
	byPID := make(map[int32]preauthorizedLockWaiter, len(waiters))
	for _, waiter := range waiters {
		byPID[waiter.pid] = waiter
	}
	for _, waiter := range waiters {
		seen := map[int32]bool{waiter.pid: true}
		frontier := append([]int32(nil), waiter.blockers...)
		reached := false
		for len(frontier) != 0 {
			pid := frontier[0]
			frontier = frontier[1:]
			if pid == blockerPID {
				reached = true
				break
			}
			if seen[pid] {
				continue
			}
			seen[pid] = true
			frontier = append(frontier, byPID[pid].blockers...)
		}
		if !reached {
			return false
		}
	}
	return true
}

func assertPreauthorizedWorkerPIDs(t *testing.T, first, all []preauthorizedLockWaiter) {
	t.Helper()
	if len(first) != 1 || len(all) != 2 || all[0].pid == all[1].pid {
		t.Fatalf("worker backend identities first=%#v all=%#v", first, all)
	}
	pids := []int32{all[0].pid, all[1].pid}
	sort.Slice(pids, func(left, right int) bool { return pids[left] < pids[right] })
	if first[0].pid != pids[0] && first[0].pid != pids[1] {
		t.Fatalf("first worker backend %d absent from final worker set %v", first[0].pid, pids)
	}
}

func TestPreauthorizedProofTerminalStatesHaveDistinctDurableAudits(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	ownerService, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := ownerService.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 3))
	if err != nil || len(minted.Authorizations) != 3 {
		t.Fatalf("mint = %#v, %v", minted, err)
	}
	service, err := endpoint.NewPreauthorizedEnrollmentPrepareService(fixture.harness.ApplicationPool(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	for index, reason := range []string{"revoked", "expired", "exhausted"} {
		authorization := minted.Authorizations[index]
		deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKey, err := deviceKey.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		claim, err := service.InitiatePreauthorized(ctx, endpoint.PreauthorizedClaimInitiationInput{EndpointUpdateVariant: "test", ProposedName: "terminal-" + reason, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), PreAuthorization: authorization.Capability})
		if err != nil || !claim.Created {
			t.Fatalf("claim %s = %#v, %v", reason, claim, err)
		}
		switch reason {
		case "revoked":
			_, err = fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state='revoked',revoked_at=clock_timestamp(),revoked_by_user_id=minted_by_user_id,generation=generation+1 WHERE id=$1`, authorization.ID)
		case "expired":
			_, err = fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state='expired',expired_at=clock_timestamp(),generation=generation+1 WHERE id=$1`, authorization.ID)
		case "exhausted":
			_, err = fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state='consumed',use_count=1,reserved_at=clock_timestamp(),consumed_at=clock_timestamp(),generation=generation+1 WHERE id=$1`, authorization.ID)
		}
		if err != nil {
			t.Fatalf("seed terminal %s: %v", reason, err)
		}
		secret, err := base64.RawURLEncoding.DecodeString(claim.Message["claimSecret"].(string))
		if err != nil {
			t.Fatal(err)
		}
		secretDigest := sha256.Sum256(secret)
		if err := store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			refused, transitionErr := endpoint.VerifyPendingClaimProofTransition(ctx, tx, endpoint.ClaimProofRequest{ClaimID: claim.Message["claimId"].(string), SecretDigest: secretDigest[:], UnsignedBody: []byte(`{"proof":"terminal"}`)}, unexpectedVerifier{t: t})
			if !refused || transitionErr != nil {
				t.Fatalf("terminal %s transition refused=%t err=%v", reason, refused, transitionErr)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var useState string
		var audits int
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT authorization_use.state,(SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events WHERE authorization_id=$1 AND event_type=$2) FROM preauthorized_enrollment_authorization_uses AS authorization_use WHERE authorization_use.authorization_id=$1`, authorization.ID, reason).Scan(&useState, &audits); err != nil {
			t.Fatal(err)
		}
		if useState != reason || audits != 1 {
			t.Fatalf("terminal %s persisted use=%s audits=%d", reason, useState, audits)
		}
	}
}
