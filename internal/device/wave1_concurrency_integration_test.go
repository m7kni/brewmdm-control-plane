package device

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceadmission"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type acceptingWave1Verifier struct{}

func (acceptingWave1Verifier) Verify(context.Context, endpoint.ProofExpectation) error { return nil }

func TestOwnerRevocationLeavesNoActiveAuthorityWhenRacingSessionCompletion(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()

	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, sessionID, challengeID := seedRevocableDevice(ctx, t, harness)
	if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM device_sessions WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("remove seed session: %v", err)
	}

	sessionService := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), sessionRandomSource(41, 42))
	revocationService := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	sessionRequest := AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("completion-racing-revocation")),
		UnsignedBody:      []byte(`{"messageType":"proof-submission"}`),
	}
	revocationRequest := OwnerRevocationRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceID: deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("revocation-racing-completion")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("revocation-racing-completion")),
	}

	start := make(chan struct{})
	var wait sync.WaitGroup
	var sessionErr, revocationErr error
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		_, sessionErr = sessionService.Complete(ctx, sessionRequest, acceptingWave1Verifier{})
	}()
	go func() {
		defer wait.Done()
		<-start
		_, revocationErr = revocationService.Revoke(ctx, revocationRequest)
	}()
	close(start)
	wait.Wait()

	if revocationErr != nil {
		t.Fatalf("concurrent revoke: %v", revocationErr)
	}
	if sessionErr != nil && !errors.Is(sessionErr, ErrDeviceAuthenticationUnavailable) {
		t.Fatalf("concurrent session completion: %v", sessionErr)
	}

	var activeEndpoints, activeKeys, activeSessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM managed_endpoints WHERE id = $1 AND status = 'active'),
		  (SELECT count(*) FROM device_keys WHERE device_id = $1 AND status = 'active'),
		  (SELECT count(*) FROM device_sessions WHERE device_id = $1 AND status = 'active')`, deviceID).
		Scan(&activeEndpoints, &activeKeys, &activeSessions); err != nil {
		t.Fatalf("read final authority: %v", err)
	}
	if activeEndpoints != 0 || activeKeys != 0 || activeSessions != 0 {
		t.Fatalf("active authority escaped revocation: endpoints=%d keys=%d sessions=%d", activeEndpoints, activeKeys, activeSessions)
	}
}

func TestConcurrentRotationCompletionsIssueExactlyOneReplacementCredential(t *testing.T) {
	t.Parallel()
	harness := startRotationSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)

	request := fixture.completionRequest(t)
	start := make(chan struct{})
	type outcome struct {
		result RotationResult
		err    error
	}
	results := make(chan outcome, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			result, err := fixture.rotation.Complete(ctx, request)
			results <- outcome{result: result, err: err}
		}()
	}
	close(start)
	wait.Wait()
	close(results)

	var issued, concurrentReplay RotationResult
	issuedCount, replayedCount := 0, 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent rotation completion: %v", result.err)
		}
		switch result.result.CredentialState {
		case endpoint.CredentialIssued:
			issuedCount++
			issued = result.result
			if result.result.CredentialState != endpoint.CredentialIssued || result.result.SessionToken == "" {
				t.Fatalf("rotation winner = %#v, want one replacement credential", result.result)
			}
		case endpoint.CredentialNotReissued:
			replayedCount++
			concurrentReplay = result.result
			if result.result.SessionToken != "" {
				t.Fatalf("concurrent rotation replay reissued credential: %#v", result.result)
			}
		default:
			t.Fatalf("concurrent rotation completion state = %q", result.result.CredentialState)
		}
	}
	if issuedCount != 1 || replayedCount != 1 {
		t.Fatalf("concurrent rotation outcomes issued=%d replayed=%d, want one of each", issuedCount, replayedCount)
	}
	if concurrentReplay.Receipt != issued.Receipt {
		t.Fatalf("concurrent rotation replay receipt = %#v, want %#v", concurrentReplay.Receipt, issued.Receipt)
	}

	var activeOldKeys, activeOldSessions, activeNewKeys, activeNewSessions, terminalReplays, rotationAudits, outboxEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_keys WHERE device_id = $1 AND id = $2 AND status = 'active'),
			(SELECT count(*) FROM device_sessions WHERE device_id = $1 AND key_id = $2 AND status = 'active'),
			(SELECT count(*) FROM device_keys WHERE device_id = $1 AND id = $3 AND status = 'active'),
			(SELECT count(*) FROM device_sessions WHERE device_id = $1 AND key_id = $3 AND status = 'active'),
			(SELECT count(*) FROM device_key_rotation_terminal_replays WHERE operation_id = $4),
			(SELECT count(*) FROM audit_events WHERE event_type = 'device.key.rotated'),
			(SELECT count(*) FROM outbox_events)`,
		fixture.deviceID, fixture.keyID, issued.Receipt.NewKeyID, request.OperationID).
		Scan(&activeOldKeys, &activeOldSessions, &activeNewKeys, &activeNewSessions, &terminalReplays, &rotationAudits, &outboxEvents); err != nil {
		t.Fatalf("read rotation authority: %v", err)
	}
	if activeOldKeys != 0 || activeOldSessions != 0 || activeNewKeys != 1 || activeNewSessions != 1 || terminalReplays != 1 || rotationAudits != 1 || outboxEvents != 1 {
		t.Fatalf("rotation left stale or duplicate state oldKeys=%d oldSessions=%d newKeys=%d newSessions=%d terminal=%d audit=%d outbox=%d", activeOldKeys, activeOldSessions, activeNewKeys, activeNewSessions, terminalReplays, rotationAudits, outboxEvents)
	}

	replay, err := fixture.rotation.Complete(ctx, request)
	if err != nil {
		t.Fatalf("winning rotation exact replay: %v", err)
	}
	if replay.CredentialState != endpoint.CredentialNotReissued || replay.SessionToken != "" || replay.Receipt != issued.Receipt {
		t.Fatalf("rotation replay = %#v, want immutable receipt without a second credential", replay)
	}
}

func TestConcurrentInvalidProofsCannotOvershootAdmissionBudget(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), nil).Issue(ctx, AuthenticationChallengeRequest{
		UnsignedBody: authenticationChallengeBody(deviceID, keyID),
	})
	if err != nil {
		t.Fatalf("issue authentication challenge: %v", err)
	}

	workerCount := int(deviceadmission.DeviceAdmissionFailedProofAttempts) + 1
	start := make(chan struct{})
	errs := make(chan error, workerCount)
	var wait sync.WaitGroup
	service := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	for worker := range workerCount {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			<-start
			_, err := service.Complete(ctx, AuthenticationSessionRequest{
				DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
				IdempotencyDigest: endpoint.IdempotencyDigest([]byte(fmt.Sprintf("concurrent-admission-%d", worker))),
				UnsignedBody:      []byte(`{"messageType":"device-session"}`),
			}, rejectingAuthenticationVerifier{})
			errs <- err
		}(worker)
	}
	close(start)
	wait.Wait()
	close(errs)

	rejected, exceeded := 0, 0
	for err := range errs {
		switch {
		case errors.Is(err, ErrDeviceAuthenticationUnavailable):
			rejected++
		case errors.Is(err, ErrDeviceAdmissionExceeded):
			exceeded++
		default:
			t.Fatalf("concurrent invalid proof error = %v", err)
		}
	}
	if rejected != int(deviceadmission.DeviceAdmissionFailedProofAttempts) || exceeded != 1 {
		t.Fatalf("concurrent admission outcomes rejected=%d exceeded=%d", rejected, exceeded)
	}

	var admissionRows, minimumFailures, maximumFailures, anomalies int
	var challengeStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_authority_admission),
			(SELECT min(failures) FROM device_authority_admission),
			(SELECT max(failures) FROM device_authority_admission),
			(SELECT count(*) FROM audit_events WHERE event_type = 'device.authentication.anomaly'),
			(SELECT status FROM device_authentication_challenges WHERE id = $1)`, challenge.ChallengeID).
		Scan(&admissionRows, &minimumFailures, &maximumFailures, &anomalies, &challengeStatus); err != nil {
		t.Fatalf("read concurrent admission state: %v", err)
	}
	wantFailures := int(deviceadmission.DeviceAdmissionFailedProofAttempts)
	if admissionRows != 2 || minimumFailures != wantFailures || maximumFailures != wantFailures || anomalies != wantFailures || challengeStatus != "failed" {
		t.Fatalf("concurrent admission state rows=%d min=%d max=%d anomalies=%d challenge=%s", admissionRows, minimumFailures, maximumFailures, anomalies, challengeStatus)
	}
}

func TestSessionCompletionCannotLeaveOldKeyAuthorityWhenRacingRotation(t *testing.T) {
	t.Parallel()
	harness := startRotationSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	rotationRequest := fixture.completionRequest(t)
	authenticationChallenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), nil).Issue(ctx, AuthenticationChallengeRequest{
		UnsignedBody: authenticationChallengeBody(fixture.deviceID, fixture.keyID),
	})
	if err != nil {
		t.Fatalf("issue concurrent authentication challenge: %v", err)
	}
	sessionRequest := AuthenticationSessionRequest{
		DeviceID:          fixture.deviceID,
		KeyID:             fixture.keyID,
		ChallengeID:       authenticationChallenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("session-racing-rotation")),
		UnsignedBody:      []byte(`{"messageType":"device-session"}`),
	}
	sessionService := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), rand.Reader)

	start := make(chan struct{})
	var wait sync.WaitGroup
	var rotationResult RotationResult
	var rotationErr error
	var sessionResult AuthenticationSessionResult
	var sessionErr error
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		rotationResult, rotationErr = fixture.rotation.Complete(ctx, rotationRequest)
	}()
	go func() {
		defer wait.Done()
		<-start
		sessionResult, sessionErr = sessionService.Complete(ctx, sessionRequest, acceptingWave1Verifier{})
	}()
	close(start)
	wait.Wait()

	if rotationErr != nil {
		t.Fatalf("concurrent rotation completion: %v", rotationErr)
	}
	if rotationResult.CredentialState != endpoint.CredentialIssued || rotationResult.SessionToken == "" {
		t.Fatalf("rotation result = %#v, want the sole surviving replacement credential", rotationResult)
	}
	if sessionErr != nil && !errors.Is(sessionErr, ErrDeviceAuthenticationUnavailable) {
		t.Fatalf("concurrent session completion: %v", sessionErr)
	}
	if sessionErr == nil && (sessionResult.CredentialState != endpoint.CredentialIssued || sessionResult.SessionToken == "") {
		t.Fatalf("session result = %#v, want issued credential only if it won before rotation", sessionResult)
	}

	var activeOldKeys, activeOldSessions, activeNewKeys, activeNewSessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_keys WHERE device_id = $1 AND id = $2 AND status = 'active'),
			(SELECT count(*) FROM device_sessions WHERE device_id = $1 AND key_id = $2 AND status = 'active'),
			(SELECT count(*) FROM device_keys WHERE device_id = $1 AND id = $3 AND status = 'active'),
			(SELECT count(*) FROM device_sessions WHERE device_id = $1 AND key_id = $3 AND status = 'active')`,
		fixture.deviceID, fixture.keyID, rotationResult.Receipt.NewKeyID).
		Scan(&activeOldKeys, &activeOldSessions, &activeNewKeys, &activeNewSessions); err != nil {
		t.Fatalf("read session/rotation authority: %v", err)
	}
	if activeOldKeys != 0 || activeOldSessions != 0 || activeNewKeys != 1 || activeNewSessions != 1 {
		t.Fatalf("session/rotation race left stale authority oldKeys=%d oldSessions=%d newKeys=%d newSessions=%d", activeOldKeys, activeOldSessions, activeNewKeys, activeNewSessions)
	}

	replay, err := fixture.rotation.Complete(ctx, rotationRequest)
	if err != nil {
		t.Fatalf("rotation replay after session race: %v", err)
	}
	if replay.CredentialState != endpoint.CredentialNotReissued || replay.SessionToken != "" || replay.Receipt != rotationResult.Receipt {
		t.Fatalf("rotation replay = %#v, want one issued replacement credential", replay)
	}
}

func TestOwnerRevocationTerminatesReplacementAuthorityAfterRotation(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	request := fixture.completionRequest(t)

	rotated, err := fixture.rotation.Complete(ctx, request)
	if err != nil {
		t.Fatalf("complete rotation: %v", err)
	}
	if rotated.CredentialState != endpoint.CredentialIssued || rotated.SessionToken == "" {
		t.Fatalf("rotation result = %#v, want replacement credential", rotated)
	}
	if _, err := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool())).Revoke(ctx, wave1RevocationRequest(owner, fixture.deviceID, "revoke-after-rotation")); err != nil {
		t.Fatalf("revoke rotated endpoint: %v", err)
	}
	assertNoActiveWave1Authority(ctx, t, harness, fixture.deviceID)

	replay, err := fixture.rotation.Complete(ctx, request)
	if err != nil {
		t.Fatalf("rotation replay after revocation: %v", err)
	}
	if replay.CredentialState != endpoint.CredentialNotReissued || replay.SessionToken != "" || replay.Receipt != rotated.Receipt {
		t.Fatalf("rotation replay after revocation = %#v, want immutable receipt without credential", replay)
	}
}

func TestRotationCannotRestoreAuthorityAfterOwnerRevocation(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	request := fixture.completionRequest(t)

	if _, err := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool())).Revoke(ctx, wave1RevocationRequest(owner, fixture.deviceID, "revoke-before-rotation")); err != nil {
		t.Fatalf("revoke endpoint: %v", err)
	}
	result, err := fixture.rotation.Complete(ctx, request)
	if !errors.Is(err, ErrDeviceRotationConflict) || result.SessionToken != "" {
		t.Fatalf("rotation after revocation result=%#v err=%v, want conflict without credential", result, err)
	}
	assertNoActiveWave1Authority(ctx, t, harness, fixture.deviceID)
}

func TestSuccessfulRotationTerminalizesEveryLiveOperationTarget(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	request := fixture.completionRequest(t)
	operationIDs := seedLiveOperationTargets(ctx, t, harness, owner.UserID, fixture.deviceID, fixture.keyID)

	if _, err := fixture.rotation.Complete(ctx, request); err != nil {
		t.Fatalf("complete rotation: %v", err)
	}
	for operationID, priorState := range operationIDs {
		var targetState string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, operationID, fixture.deviceID).Scan(&targetState); err != nil {
			t.Fatalf("read %s target: %v", priorState, err)
		}
		if targetState != "target-authority-revoked" {
			t.Fatalf("%s target state=%s", priorState, targetState)
		}
		if priorState == "queued" {
			continue
		}
		var attemptState, disposition string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state, terminal_disposition FROM operation_delivery_attempts WHERE operation_id=$1 AND endpoint_id=$2`, operationID, fixture.deviceID).Scan(&attemptState, &disposition); err != nil {
			t.Fatalf("read %s attempt: %v", priorState, err)
		}
		wantDisposition := "authority-revoked"
		if priorState == "running" {
			wantDisposition = "authority-revoked-postcondition-unavailable"
		}
		if attemptState != "target-authority-revoked" || disposition != wantDisposition {
			t.Fatalf("%s attempt=%s disposition=%q", priorState, attemptState, disposition)
		}
	}
	var auditEvents, targetAuditEvents, outboxEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='device.key.rotated'), (SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal'), (SELECT count(*) FROM outbox_events)`).Scan(&auditEvents, &targetAuditEvents, &outboxEvents); err != nil {
		t.Fatalf("read rotation evidence: %v", err)
	}
	if auditEvents != 1 || targetAuditEvents != len(operationIDs) || outboxEvents != 1+len(operationIDs) {
		t.Fatalf("rotation evidence audit=%d targetAudit=%d outbox=%d", auditEvents, targetAuditEvents, outboxEvents)
	}
}

func TestRotationRollsBackAuthorityAndOperationStateWhenTerminalizationFails(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	request := fixture.completionRequest(t)
	operationIDs := seedLiveOperationTargets(ctx, t, harness, owner.UserID, fixture.deviceID, fixture.keyID)
	service := NewRotationService(harness.ApplicationPool(), audit.NewPostgresAppender(), rand.Reader, failingAuthorityTerminalizer{err: errors.New("terminalizer unavailable")})

	if _, err := service.Complete(ctx, request); !errors.Is(err, ErrDeviceRotationUnavailable) {
		t.Fatalf("Complete() error = %v, want unavailable", err)
	}
	assertRotationRolledBack(ctx, t, harness, request.OperationID, fixture.deviceID)
	for operationID, state := range operationIDs {
		var actual string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, operationID, fixture.deviceID).Scan(&actual); err != nil {
			t.Fatalf("read %s target: %v", state, err)
		}
		if actual != state {
			t.Fatalf("target state=%s, want %s", actual, state)
		}
	}
}

func TestOwnerRevocationLeavesNoAuthorityWhenRacingRotation(t *testing.T) {
	t.Parallel()
	harness := startRotationServiceSchema(t)
	ctx := context.Background()
	fixture := newWave1RotationFixture(ctx, t, harness)
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	rotationRequest := fixture.completionRequest(t)

	start := make(chan struct{})
	var wait sync.WaitGroup
	var rotationResult RotationResult
	var rotationErr, revocationErr error
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		rotationResult, rotationErr = fixture.rotation.Complete(ctx, rotationRequest)
	}()
	go func() {
		defer wait.Done()
		<-start
		_, revocationErr = NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool())).Revoke(ctx, wave1RevocationRequest(owner, fixture.deviceID, "revoke-racing-rotation"))
	}()
	close(start)
	wait.Wait()

	if revocationErr != nil {
		t.Fatalf("concurrent revoke: %v", revocationErr)
	}
	if rotationErr != nil && !errors.Is(rotationErr, ErrDeviceRotationConflict) {
		t.Fatalf("concurrent rotation: %v", rotationErr)
	}
	if rotationErr == nil && (rotationResult.CredentialState != endpoint.CredentialIssued || rotationResult.SessionToken == "") {
		t.Fatalf("successful concurrent rotation = %#v, want one transient replacement credential", rotationResult)
	}
	assertNoActiveWave1Authority(ctx, t, harness, fixture.deviceID)
}

func TestTerminalOperationIngressRacingAuthorityFenceIsSerializable(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	testCases := []struct {
		name      string
		authority string
		ingress   string
		order     string
	}{
		{name: "result first then Owner revocation", authority: "revocation", ingress: "result", order: "result-first"},
		{name: "Owner revocation first then result", authority: "revocation", ingress: "result", order: "fence-first"},
		{name: "result first then device-key rotation", authority: "rotation", ingress: "result", order: "result-first"},
		{name: "device-key rotation first then result", authority: "rotation", ingress: "result", order: "fence-first"},
		{name: "result against Owner revocation", authority: "revocation", ingress: "result"},
		{name: "failure against Owner revocation", authority: "revocation", ingress: "failure"},
		{name: "result against device-key rotation", authority: "rotation", ingress: "result"},
		{name: "failure against device-key rotation", authority: "rotation", ingress: "failure"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			harness.Reset(t)
			ctx := context.Background()
			applyRotationServiceSchema(ctx, t, harness)
			owner := seedRevocationOwner(ctx, t, harness, "owner")

			var deviceID, keyID, sessionID string
			var fence func() error
			switch testCase.authority {
			case "revocation":
				deviceID, keyID, sessionID, _ = seedRevocableDeviceInRotationSchema(ctx, t, harness, owner.UserID)
				service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
				request := wave1RevocationRequest(owner, deviceID, "operation-ingress-race-"+testCase.ingress)
				fence = func() error {
					_, err := service.Revoke(ctx, request)
					return err
				}
			case "rotation":
				fixture := newWave1RotationFixture(ctx, t, harness)
				request := fixture.completionRequest(t)
				deviceID, keyID = fixture.deviceID, fixture.keyID
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM device_sessions WHERE device_id=$1 AND key_id=$2 AND status='active'`, deviceID, keyID).Scan(&sessionID); err != nil {
					t.Fatalf("read rotation device session: %v", err)
				}
				fence = func() error {
					_, err := fixture.rotation.Complete(ctx, request)
					return err
				}
			default:
				t.Fatalf("unknown authority fence %q", testCase.authority)
			}

			running := prepareRunningOperationAuthorityRace(ctx, t, harness, owner, deviceID, keyID, sessionID, testCase.name)
			var ingress func() error
			switch testCase.ingress {
			case "result":
				result := operationAuthorityRaceResult(ctx, t, harness, running)
				ingress = func() error {
					_, err := running.store.AcceptResult(ctx, running.binding, result)
					return err
				}
			case "failure":
				failure := protocol.OperationFailureRequestV1{
					OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
					OperationID:     running.offer.OperationID, DeliveryAttemptID: running.offer.DeliveryAttemptID, OfferDigest: running.offer.OfferDigest,
					JournalDigest: running.journalDigest, Stage: "post-start", FailureReason: "report-construction-or-reservation-unavailable", FailedAt: running.startedAt,
				}
				ingress = func() error {
					_, err := running.store.AcceptFailure(ctx, running.binding, failure)
					return err
				}
			default:
				t.Fatalf("unknown ingress %q", testCase.ingress)
			}

			if testCase.order != "" {
				var ingressErr, fenceErr error
				if testCase.order == "result-first" {
					ingressErr = ingress()
					fenceErr = fence()
					if ingressErr != nil {
						t.Fatalf("result before authority fence: %v", ingressErr)
					}
				} else {
					fenceErr = fence()
					ingressErr = ingress()
					if !errors.Is(ingressErr, command.ErrUnauthorized) {
						t.Fatalf("result after authority fence: %v, want unauthorized", ingressErr)
					}
				}
				if fenceErr != nil {
					t.Fatalf("authority fence: %v", fenceErr)
				}
				assertSerializableOperationAuthorityRace(ctx, t, harness, running, testCase.ingress, ingressErr)
				return
			}
			start := make(chan struct{})
			var wait sync.WaitGroup
			var ingressErr, fenceErr error
			wait.Add(2)
			go func() {
				defer wait.Done()
				<-start
				ingressErr = ingress()
			}()
			go func() {
				defer wait.Done()
				<-start
				fenceErr = fence()
			}()
			close(start)
			wait.Wait()

			if fenceErr != nil {
				t.Fatalf("authority fence: %v", fenceErr)
			}
			assertSerializableOperationAuthorityRace(ctx, t, harness, running, testCase.ingress, ingressErr)
		})
	}
}

type runningOperationAuthorityRace struct {
	store         *command.Store
	binding       command.DeviceBinding
	offer         protocol.OperationOfferV1
	journalDigest string
	preState      string
	startedAt     uint64
}

func prepareRunningOperationAuthorityRace(ctx context.Context, t *testing.T, harness *testdb.Harness, owner auth.Session, deviceID, keyID, sessionID, material string) runningOperationAuthorityRace {
	t.Helper()
	seedOperationAuthorityRacePolicy(ctx, t, harness, owner.UserID, deviceID, material)
	store := command.NewStore(harness.ApplicationPool())
	idempotency := sha256.Sum256([]byte("operation-authority-race-idempotency-" + material))
	fingerprint := sha256.Sum256([]byte("operation-authority-race-request-" + material))
	created, err := store.Create(ctx, command.CreateInput{
		OwnerUserID: owner.UserID, SessionID: owner.ID, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:],
		Operation:         protocol.HomebrewPolicyOperationV1Install,
		Target:            protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs: []string{deviceID},
	})
	if err != nil {
		t.Fatalf("create genuine command target: %v", err)
	}
	binding := command.DeviceBinding{EndpointID: deviceID, KeyID: keyID, SessionID: sessionID}
	offer, err := store.NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("offer genuine command target: %v", err)
	}
	if offer.OperationID != created.Request.OperationID {
		t.Fatalf("offered operation=%s, want %s", offer.OperationID, created.Request.OperationID)
	}
	journal := operationAuthorityRaceDigest("journal-" + material)
	acknowledgement := protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, AcknowledgedAt: offer.OfferedAt,
	}
	if _, err := store.Acknowledge(ctx, binding, acknowledgement); err != nil {
		t.Fatalf("acknowledge genuine command target: %v", err)
	}
	preState := operationAuthorityRaceDigest("pre-state-" + material)
	start := protocol.OperationStartRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: journal, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: preState, RequestedAt: offer.OfferedAt,
	}
	receipt, err := store.Start(ctx, binding, start)
	if err != nil {
		t.Fatalf("start genuine command target: %v", err)
	}
	return runningOperationAuthorityRace{store: store, binding: binding, offer: offer, journalDigest: journal, preState: preState, startedAt: receipt.AcceptedAt}
}

func seedOperationAuthorityRacePolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, deviceID, material string) {
	t.Helper()
	rootFingerprint := sha256.Sum256([]byte("operation-authority-race-root-" + material))
	baselineDigest := sha256.Sum256([]byte("operation-authority-race-baseline-" + material))
	effectiveDigest := sha256.Sum256([]byte("operation-authority-race-effective-" + material))
	envelopeDigest := sha256.Sum256([]byte("operation-authority-race-envelope-" + material))
	transportDigest := sha256.Sum256([]byte("operation-authority-race-transport-" + material))
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`, publicKey, rootFingerprint[:], make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatalf("seed operation policy root: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.NewString(), ownerID, []byte("policy"), baselineDigest[:]); err != nil {
		t.Fatalf("seed operation policy baseline: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, deviceID, effectiveDigest[:], envelopeDigest[:], []byte("transport"), transportDigest[:]); err != nil {
		t.Fatalf("seed operation effective policy: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`); err != nil {
		t.Fatalf("activate operation policy: %v", err)
	}
}

func operationAuthorityRaceResult(ctx context.Context, t *testing.T, harness *testdb.Harness, running runningOperationAuthorityRace) protocol.OperationResultV1 {
	t.Helper()
	postState := operationAuthorityRaceDigest("post-state-" + running.offer.OperationID)
	report := protocol.HomebrewContainmentReportV1{
		SchemaID: protocol.HomebrewContainmentReportV1SchemaID, ProtocolVersion: protocol.HomebrewContainmentReportV1ProtocolVersion,
		ExecutionID: running.offer.OperationID, Operation: running.offer.Operation, Target: running.offer.Target,
		EffectiveRevision: running.offer.PolicyIdentity.EffectiveRevision, AuthenticatedEnvelopeDigest: running.offer.PolicyIdentity.AuthenticatedEnvelopeDigest,
		PlanDigest: operationAuthorityRaceDigest("plan-" + running.offer.OperationID), PreStateDigest: running.preState, PostStateDigest: &postState,
		Outcome: protocol.HomebrewContainmentOutcomeV1ExecutedContained, UnexpectedChanges: []protocol.HomebrewContainmentChangeV1{},
	}
	reportDigest, err := protocol.HashHomebrewContainmentReportV1(report)
	if err != nil {
		t.Fatalf("hash containment report: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'compliant',clock_timestamp())`, running.binding.EndpointID, running.offer.OperationID, reportDigest[:], running.offer.Operation, running.offer.Target.Kind, running.offer.Target.Identity, running.offer.PolicyIdentity.EffectiveRevision, running.offer.PolicyIdentity.AuthenticatedEnvelopeDigest, report.PlanDigest, running.preState, postState, report.Outcome); err != nil {
		t.Fatalf("seed containment report: %v", err)
	}
	emptyDigest := sha256.Sum256(nil)
	manifest := protocol.OperationOutputManifestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(emptyDigest),
	}
	return protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     running.offer.OperationID, DeliveryAttemptID: running.offer.DeliveryAttemptID, OfferDigest: running.offer.OfferDigest,
		JournalDigest: running.journalDigest, PostStateDigest: &postState,
		ContainmentReportDigest: protocol.EncodeHomebrewContainmentReportDigestV1(reportDigest), OutputManifest: manifest, CompletedAt: running.startedAt,
	}
}

func assertSerializableOperationAuthorityRace(ctx context.Context, t *testing.T, harness *testdb.Harness, running runningOperationAuthorityRace, ingress string, ingressErr error) {
	t.Helper()
	var targetState, targetDisposition, attemptState, attemptDisposition string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT target.state,target.terminal_disposition,attempt.state,attempt.terminal_disposition
		FROM operation_targets target JOIN operation_delivery_attempts attempt ON attempt.id=target.current_delivery_attempt_id
		WHERE target.operation_id=$1 AND target.endpoint_id=$2`, running.offer.OperationID, running.binding.EndpointID).Scan(&targetState, &targetDisposition, &attemptState, &attemptDisposition); err != nil {
		t.Fatalf("read raced operation state: %v", err)
	}
	var resultReceipts, failureReceipts, manifests, chunks int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2),
		(SELECT count(*) FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2),
		(SELECT count(*) FROM operation_output_manifests WHERE operation_id=$1 AND endpoint_id=$2),
		(SELECT count(*) FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2)`, running.offer.OperationID, running.binding.EndpointID).Scan(&resultReceipts, &failureReceipts, &manifests, &chunks); err != nil {
		t.Fatalf("read raced ingress evidence: %v", err)
	}
	var terminalAudits int
	var auditState, auditDisposition string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),min(data->>'targetState'),min(data->>'terminalDisposition')
		FROM audit_events WHERE event_type='operation.target.terminal' AND subject_id=$1 AND data->>'operationId'=$2`, running.binding.EndpointID, running.offer.OperationID).Scan(&terminalAudits, &auditState, &auditDisposition); err != nil {
		t.Fatalf("read raced terminal audit: %v", err)
	}
	var audits, deliveries, outbox, linkedOutbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM audit_events),
		(SELECT count(*) FROM audit_events a JOIN outbox_events o ON (o.payload->>'auditEventId')::uuid=a.id
		 WHERE a.event_type='access.delivery.decision' AND a.subject_id=$1 AND a.data->>'target'=$2 AND a.data->>'reason'='allowed'),
		(SELECT count(*) FROM outbox_events),
		(SELECT count(*) FROM outbox_events event JOIN audit_events audit_record ON audit_record.id=(event.payload->>'auditEventId')::uuid)`, running.offer.OperationID, running.binding.EndpointID).Scan(&audits, &deliveries, &outbox, &linkedOutbox); err != nil {
		t.Fatalf("read raced audit/outbox evidence: %v", err)
	}
	if terminalAudits != 1 || deliveries != 1 || audits != 4 || outbox != audits || linkedOutbox != outbox {
		t.Fatalf("raced audit/outbox terminal=%d delivery=%d audits=%d outbox=%d linked=%d", terminalAudits, deliveries, audits, outbox, linkedOutbox)
	}

	if ingressErr == nil {
		if ingress == "result" {
			if targetState != "succeeded" || targetDisposition != "succeeded" || attemptState != "completed" || attemptDisposition != "succeeded" || resultReceipts != 1 || failureReceipts != 0 || manifests != 1 || chunks != 0 || auditState != "succeeded" || auditDisposition != "succeeded" {
				t.Fatalf("result winner left target=%s/%s attempt=%s/%s result=%d failure=%d manifests=%d chunks=%d audit=%s/%s", targetState, targetDisposition, attemptState, attemptDisposition, resultReceipts, failureReceipts, manifests, chunks, auditState, auditDisposition)
			}
			return
		}
		if targetState != "failed" || targetDisposition != "failed" || attemptState != "completed" || attemptDisposition != "failed" || resultReceipts != 0 || failureReceipts != 1 || manifests != 0 || chunks != 0 || auditState != "failed" || auditDisposition != "failed" {
			t.Fatalf("failure winner left target=%s/%s attempt=%s/%s result=%d failure=%d manifests=%d chunks=%d audit=%s/%s", targetState, targetDisposition, attemptState, attemptDisposition, resultReceipts, failureReceipts, manifests, chunks, auditState, auditDisposition)
		}
		return
	}

	if !errors.Is(ingressErr, command.ErrUnauthorized) {
		t.Fatalf("fenced ingress error=%v, want unauthorized", ingressErr)
	}
	if targetState != "target-authority-revoked" || targetDisposition != "authority-revoked-postcondition-unavailable" || attemptState != "target-authority-revoked" || attemptDisposition != "authority-revoked-postcondition-unavailable" || resultReceipts != 0 || failureReceipts != 0 || manifests != 0 || chunks != 0 || auditState != "target-authority-revoked" || auditDisposition != "authority-revoked-postcondition-unavailable" {
		t.Fatalf("fence winner left target=%s/%s attempt=%s/%s result=%d failure=%d manifests=%d chunks=%d audit=%s/%s", targetState, targetDisposition, attemptState, attemptDisposition, resultReceipts, failureReceipts, manifests, chunks, auditState, auditDisposition)
	}
}

func operationAuthorityRaceDigest(material string) string {
	return protocol.EncodeOperationDigestV1(sha256.Sum256([]byte(material)))
}

type wave1RotationFixture struct {
	rotation    *RotationService
	deviceID    string
	keyID       string
	token       []byte
	tokenDigest []byte
	currentKey  *ecdsa.PrivateKey
}

func newWave1RotationFixture(ctx context.Context, t *testing.T, harness *testdb.Harness) wave1RotationFixture {
	t.Helper()
	currentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate current P-256 key: %v", err)
	}
	deviceID, keyID, sessionID, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := []byte("wave-one-rotation-session-" + sessionID)
	tokenDigest := sha256.Sum256(token)
	currentPublic := p256PublicBytes(t, currentKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES ($1::uuid,'Wave 1 concurrency endpoint ' || $1::uuid::text,'test','active',gen_random_uuid(),clock_timestamp())`, deviceID); err != nil {
		t.Fatalf("seed rotation endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, currentPublic); err != nil {
		t.Fatalf("seed rotation key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES ($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challengeID, deviceID, keyID, []byte("wave-one-challenge"), []byte("wave-one-body")); err != nil {
		t.Fatalf("seed rotation session challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, deviceID, keyID, challengeID, tokenDigest[:]); err != nil {
		t.Fatalf("seed rotation session: %v", err)
	}
	return wave1RotationFixture{
		rotation:    NewRotationService(harness.ApplicationPool(), audit.NewPostgresAppender(), rand.Reader, command.NewStore(harness.ApplicationPool())),
		deviceID:    deviceID,
		keyID:       keyID,
		token:       token,
		tokenDigest: tokenDigest[:],
		currentKey:  currentKey,
	}
}

func (fixture wave1RotationFixture) completionRequest(t *testing.T) RotationCompletionRequest {
	t.Helper()
	proposedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate proposed P-256 key: %v", err)
	}
	proposedPublic := p256PublicBytes(t, proposedKey)
	initiation, err := json.Marshal(map[string]any{
		"messageType":       "device-key-rotation-initiation",
		"protocolVersion":   devicelifecycle.DeviceLifecycleV1ProtocolVersion,
		"proposedPublicKey": base64.RawURLEncoding.EncodeToString(proposedPublic),
	})
	if err != nil {
		t.Fatalf("marshal rotation initiation: %v", err)
	}
	challenges, err := fixture.rotation.IssueChallenges(context.Background(), RotationChallengeRequest{
		SessionTokenDigest: fixture.tokenDigest,
		ProposedPublicKey:  base64.RawURLEncoding.EncodeToString(proposedPublic),
		UnsignedBody:       initiation,
	})
	if err != nil {
		t.Fatalf("issue rotation challenges: %v", err)
	}
	authorizeSignature := signLifecycle(t, fixture.currentKey, challenges.Authorize)
	possessionSignature := signLifecycle(t, proposedKey, challenges.Possession)
	completion, err := json.Marshal(map[string]any{
		"messageType":     "device-key-rotation-completion",
		"protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion,
		"authorizeProof":  map[string]any{"proofKind": "device-key-rotation-authorize", "challengeId": challenges.Authorize.ChallengeID, "signature": authorizeSignature},
		"possessionProof": map[string]any{"proofKind": "device-key-rotation-possession", "challengeId": challenges.Possession.ChallengeID, "signature": possessionSignature},
	})
	if err != nil {
		t.Fatalf("marshal rotation completion: %v", err)
	}
	return RotationCompletionRequest{
		SessionTokenDigest:   fixture.tokenDigest,
		TerminalReplayDigest: RotationTerminalReplayDigest(fixture.token),
		OperationID:          challenges.Authorize.OperationID,
		IdempotencyDigest:    endpoint.IdempotencyDigest([]byte("wave-one-rotation-" + challenges.Authorize.OperationID)),
		UnsignedBody:         completion,
		AuthorizeProof:       devicelifecycle.RotationProof{ProofKind: "device-key-rotation-authorize", ChallengeID: challenges.Authorize.ChallengeID, Signature: authorizeSignature},
		PossessionProof:      devicelifecycle.RotationProof{ProofKind: "device-key-rotation-possession", ChallengeID: challenges.Possession.ChallengeID, Signature: possessionSignature},
	}
}

func wave1RevocationRequest(owner auth.Session, deviceID, material string) OwnerRevocationRequest {
	return OwnerRevocationRequest{
		OwnerUserID:        owner.UserID,
		SessionID:          owner.ID,
		DeviceID:           deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte(material)),
		RequestFingerprint: endpoint.RequestFingerprint([]byte(material)),
	}
}

func assertNoActiveWave1Authority(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string) {
	t.Helper()
	var activeEndpoints, activeKeys, activeSessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM managed_endpoints WHERE id = $1 AND status = 'active'),
			(SELECT count(*) FROM device_keys WHERE device_id = $1 AND status = 'active'),
			(SELECT count(*) FROM device_sessions WHERE device_id = $1 AND status = 'active')`, deviceID).
		Scan(&activeEndpoints, &activeKeys, &activeSessions); err != nil {
		t.Fatalf("read final revoked authority: %v", err)
	}
	if activeEndpoints != 0 || activeKeys != 0 || activeSessions != 0 {
		t.Fatalf("revocation left authority endpoint=%d keys=%d sessions=%d", activeEndpoints, activeKeys, activeSessions)
	}
}

// applyRotationServiceSchema applies the rotation service schema to a
// Start harness that the caller has just reset.
func applyRotationServiceSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if err := appschema.Apply(ctx, harness.MigrationPool(), rotationServiceSchemaSource(t)); err != nil {
		t.Fatal(err)
	}
	defaultEndpointPlatform(ctx, t, harness)
}
