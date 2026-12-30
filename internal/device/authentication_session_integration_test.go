package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceadmission"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

type acceptingAuthenticationVerifier struct {
	got chan<- endpoint.ProofExpectation
}

func (verifier acceptingAuthenticationVerifier) Verify(_ context.Context, expected endpoint.ProofExpectation) error {
	verifier.got <- expected
	return nil
}

type rejectingAuthenticationVerifier struct{}

func (rejectingAuthenticationVerifier) Verify(context.Context, endpoint.ProofExpectation) error {
	return errors.New("invalid proof")
}

type unexpectedAuthenticationVerifier struct {
	t *testing.T
}

func (verifier unexpectedAuthenticationVerifier) Verify(context.Context, endpoint.ProofExpectation) error {
	verifier.t.Helper()
	verifier.t.Fatal("terminal replay or unresolved candidate must not invoke proof verification")
	return nil
}

type rejectedAuthenticationAuditAppender struct{}

func (rejectedAuthenticationAuditAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit unavailable")
}

func TestAuthenticationSessionReceiptCarriesLockedInstanceIdentityThroughExactReplay(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	wantInstanceID := readInstanceID(ctx, t, harness).String()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(9, 10)).Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)})
	if err != nil {
		t.Fatalf("issue authentication challenge: %v", err)
	}
	request := AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("session-instance-identity")),
		UnsignedBody:      []byte(`{"messageType":"proof-submission"}`),
	}
	service := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), sessionRandomSource(11, 12))
	issued, err := service.Complete(ctx, request, acceptingAuthenticationVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err != nil {
		t.Fatalf("issue session: %v", err)
	}
	if issued.CredentialState != endpoint.CredentialIssued || issued.SessionToken == "" {
		t.Fatalf("issued result = %#v, want credential", issued)
	}
	assertAuthenticationSessionReceiptInstanceID(t, issued.Receipt, wantInstanceID)

	replayed, err := service.Complete(ctx, request, unexpectedAuthenticationVerifier{t: t})
	if err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if replayed.CredentialState != endpoint.CredentialNotReissued || replayed.SessionToken != "" || replayed.Receipt != issued.Receipt {
		t.Fatalf("replay = %#v, want identical receipt without credential", replayed)
	}
	assertAuthenticationSessionReceiptInstanceID(t, replayed.Receipt, wantInstanceID)
}

func assertAuthenticationSessionReceiptInstanceID(t *testing.T, receipt AuthenticationSessionReceipt, wantInstanceID string) {
	t.Helper()
	encoded, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal session receipt: %v", err)
	}
	var transport map[string]any
	if err := json.Unmarshal(encoded, &transport); err != nil {
		t.Fatalf("decode session receipt: %v", err)
	}
	if got := transport["instanceId"]; got != wantInstanceID {
		t.Fatalf("receipt instanceId = %#v, want %q", got, wantInstanceID)
	}
}

func TestAuthenticationSessionConcurrentWinnerReturnsOneTokenAndExactReplayNeverReissues(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	wantInstanceID := readInstanceID(ctx, t, harness).String()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(11, 12)).Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: capableAuthenticationChallengeBody(deviceID, keyID)})
	if err != nil {
		t.Fatalf("issue authentication challenge: %v", err)
	}
	request := AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("device-session-receipt")),
		UnsignedBody:      []byte(`{"messageType":"proof-submission"}`),
	}
	service := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), sessionRandomSource(13, 14))
	expectations := make(chan endpoint.ProofExpectation, 1)
	start := make(chan struct{})
	type outcome struct {
		result AuthenticationSessionResult
		err    error
	}
	outcomes := make(chan outcome, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			result, err := service.Complete(ctx, request, acceptingAuthenticationVerifier{got: expectations})
			outcomes <- outcome{result: result, err: err}
		}()
	}
	close(start)
	workers.Wait()
	close(outcomes)
	var issued, replayed int
	var first AuthenticationSessionResult
	var concurrentReplay AuthenticationSessionResult
	for outcome := range outcomes {
		if outcome.err != nil {
			t.Fatalf("concurrent Complete(): %v", outcome.err)
		}
		switch outcome.result.CredentialState {
		case endpoint.CredentialIssued:
			issued++
			first = outcome.result
			if outcome.result.SessionToken == "" {
				t.Fatal("winning session completion omitted token")
			}
		case endpoint.CredentialNotReissued:
			replayed++
			concurrentReplay = outcome.result
			if outcome.result.SessionToken != "" {
				t.Fatal("concurrent replay reissued token")
			}
		default:
			t.Fatalf("unexpected credential state %q", outcome.result.CredentialState)
		}
	}
	if issued != 1 || replayed != 1 {
		t.Fatalf("concurrent outcomes issued=%d replayed=%d, want 1/1", issued, replayed)
	}
	if first.Receipt.InstanceID != wantInstanceID || concurrentReplay.Receipt != first.Receipt {
		t.Fatalf("concurrent receipts = issued %#v replay %#v, want locked instance %q and exact replay", first.Receipt, concurrentReplay.Receipt, wantInstanceID)
	}
	proof := <-expectations
	if proof.InstanceID == "" || proof.Purpose != "device-session" || proof.DeviceID != deviceID || proof.KeyID != keyID || proof.ChallengeID != challenge.ChallengeID {
		t.Fatalf("proof expectation lost locked authority: %#v", proof)
	}
	rawToken, err := base64.RawURLEncoding.DecodeString(first.SessionToken)
	if err != nil || len(rawToken) != int(deviceauthv2.DeviceAuthenticationV2CredentialBytes) {
		t.Fatalf("issued session credential len=%d err=%v", len(rawToken), err)
	}
	wantTokenDigest := sha256.Sum256(rawToken)
	var storedTokenDigest []byte
	var storedCapabilities []string
	var sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT token_digest, reader_capabilities, (SELECT count(*) FROM device_sessions) FROM device_sessions WHERE id = $1`, first.Receipt.SessionID).Scan(&storedTokenDigest, &storedCapabilities, &sessions); err != nil {
		t.Fatalf("read session authority: %v", err)
	}
	if !bytes.Equal(storedTokenDigest, wantTokenDigest[:]) || sessions != 1 || len(storedCapabilities) != 1 || storedCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
		t.Fatalf("session digest/capabilities/count mismatch capabilities=%v count=%d", storedCapabilities, sessions)
	}
	if got, want := first.Receipt.IdleExpiresAt.Sub(first.Receipt.IssuedAt), time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds)*time.Second; got != want {
		t.Fatalf("idle lifetime = %v, want %v", got, want)
	}
	if got, want := first.Receipt.AbsoluteExpiresAt.Sub(first.Receipt.IssuedAt), time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)*time.Second; got != want {
		t.Fatalf("absolute lifetime = %v, want %v", got, want)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE device_authentication_challenges SET issued_at = clock_timestamp() - interval '2 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, challenge.ChallengeID); err != nil {
		t.Fatalf("expire terminal challenge: %v", err)
	}
	replay, err := service.Complete(ctx, request, unexpectedAuthenticationVerifier{t: t})
	if err != nil {
		t.Fatalf("terminal exact replay: %v", err)
	}
	if replay.CredentialState != endpoint.CredentialNotReissued || replay.SessionToken != "" || replay.Receipt != first.Receipt {
		t.Fatalf("terminal replay = %#v, want identical receipt without token", replay)
	}
	var replayCapabilities []string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_sessions WHERE id = $1`, first.Receipt.SessionID).Scan(&replayCapabilities); err != nil {
		t.Fatalf("read replayed session capabilities: %v", err)
	}
	if len(replayCapabilities) != 1 || replayCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
		t.Fatalf("terminal replay changed session capabilities: %v", replayCapabilities)
	}
	changed := request
	changed.UnsignedBody = []byte(`{"messageType":"changed"}`)
	if _, err := service.Complete(ctx, changed, unexpectedAuthenticationVerifier{t: t}); !errors.Is(err, ErrDeviceAuthenticationConflict) {
		t.Fatalf("changed idempotency reuse = %v, want conflict", err)
	}
	var anomalies int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'device.authentication.anomaly'`).Scan(&anomalies); err != nil {
		t.Fatalf("count authentication anomalies: %v", err)
	}
	if anomalies != 0 {
		t.Fatalf("success/replay emitted %d anomaly event(s)", anomalies)
	}
}

func TestAuthenticationFailureAtomicallyConsumesChallengeRecordsBothBudgetsAndAuditsKnownDevice(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(15, 16)).Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)})
	if err != nil {
		t.Fatalf("issue challenge: %v", err)
	}
	service := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	result, err := service.Complete(ctx, AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("failed-session")), UnsignedBody: []byte("{}"),
	}, rejectingAuthenticationVerifier{})
	if !errors.Is(err, ErrDeviceAuthenticationUnavailable) || result.SessionToken != "" {
		t.Fatalf("invalid proof result=%#v err=%v", result, err)
	}
	var failedChallenges, preFailures, postFailures, audits, outbox, sessions int
	var anomalyClass, ceremony, expected, observed, disposition, auditDeviceID, auditKeyID, auditChallengeID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM device_authentication_challenges WHERE id = $1 AND status = 'failed' AND consumed_at IS NOT NULL),
		  (SELECT COALESCE(sum(failures), 0) FROM device_authority_admission WHERE key_kind = 'pre-resolution'),
		  (SELECT COALESCE(sum(failures), 0) FROM device_authority_admission WHERE key_kind = 'post-resolution'),
		  (SELECT count(*) FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT count(*) FROM outbox_events),
		  (SELECT count(*) FROM device_sessions),
		  (SELECT data->>'anomalyClass' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'ceremony' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'expected' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'observed' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'disposition' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'deviceId' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'keyId' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'challengeId' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2)`, challenge.ChallengeID, deviceID).Scan(
		&failedChallenges, &preFailures, &postFailures, &audits, &outbox, &sessions,
		&anomalyClass, &ceremony, &expected, &observed, &disposition, &auditDeviceID, &auditKeyID, &auditChallengeID,
	); err != nil {
		t.Fatalf("read invalid-proof effects: %v", err)
	}
	if failedChallenges != 1 || preFailures != 1 || postFailures != 1 || audits != 1 || outbox != 1 || sessions != 0 {
		t.Fatalf("invalid-proof effects challenge=%d pre=%d post=%d audit=%d outbox=%d sessions=%d", failedChallenges, preFailures, postFailures, audits, outbox, sessions)
	}
	if anomalyClass != "session-proof-verification-failed" || ceremony != "device-session" || expected != "proof-valid" || observed != "proof-invalid" || disposition != "refused" || auditDeviceID != deviceID || auditKeyID != keyID || auditChallengeID != challenge.ChallengeID {
		t.Fatalf("invalid-proof anomaly class=%q ceremony=%q expected=%q observed=%q disposition=%q device=%q key=%q challenge=%q", anomalyClass, ceremony, expected, observed, disposition, auditDeviceID, auditKeyID, auditChallengeID)
	}
}

func TestTerminalAuthenticationChallengeRecordsBothBudgetsAndAuditsWithoutTransition(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(17, 18)).Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)})
	if err != nil {
		t.Fatalf("issue authentication challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'failed', consumed_at = clock_timestamp() WHERE id = $1`, challenge.ChallengeID); err != nil {
		t.Fatalf("make authentication challenge terminal: %v", err)
	}
	service := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	if _, err := service.Complete(ctx, AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("terminal-session")), UnsignedBody: []byte("{}"),
	}, unexpectedAuthenticationVerifier{t: t}); !errors.Is(err, ErrDeviceAuthenticationUnavailable) {
		t.Fatalf("terminal authentication challenge = %v, want generic unavailable", err)
	}
	var terminalChallenges, preFailures, postFailures, audits, outbox int
	var anomalyClass, disposition, auditChallengeID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM device_authentication_challenges WHERE id = $1 AND status = 'failed' AND consumed_at IS NOT NULL),
		  (SELECT COALESCE(sum(failures), 0) FROM device_authority_admission WHERE key_kind = 'pre-resolution'),
		  (SELECT COALESCE(sum(failures), 0) FROM device_authority_admission WHERE key_kind = 'post-resolution'),
		  (SELECT count(*) FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT count(*) FROM outbox_events),
		  (SELECT data->>'anomalyClass' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'disposition' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2),
		  (SELECT data->>'challengeId' FROM audit_events WHERE event_type = 'device.authentication.anomaly' AND subject_id = $2)`, challenge.ChallengeID, deviceID).Scan(
		&terminalChallenges, &preFailures, &postFailures, &audits, &outbox,
		&anomalyClass, &disposition, &auditChallengeID,
	); err != nil {
		t.Fatalf("read terminal-challenge effects: %v", err)
	}
	if terminalChallenges != 1 || preFailures != 1 || postFailures != 1 || audits != 1 || outbox != 1 {
		t.Fatalf("terminal-challenge effects challenge=%d pre=%d post=%d audit=%d outbox=%d", terminalChallenges, preFailures, postFailures, audits, outbox)
	}
	if anomalyClass != "session-challenge-terminal" || disposition != "refused" || auditChallengeID != challenge.ChallengeID {
		t.Fatalf("terminal-challenge anomaly class=%q disposition=%q challenge=%q", anomalyClass, disposition, auditChallengeID)
	}
}

func TestUnknownAuthenticationFailureRecordsOnlyPreResolutionWithoutAudit(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	service := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	request := AuthenticationSessionRequest{
		DeviceID: uuidString(21), KeyID: uuidString(22), ChallengeID: uuidString(23),
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("unknown-session")), UnsignedBody: []byte("{}"),
	}
	if _, err := service.Complete(ctx, request, unexpectedAuthenticationVerifier{t: t}); !errors.Is(err, ErrDeviceAuthenticationUnavailable) {
		t.Fatalf("unknown authentication = %v, want generic unavailable", err)
	}
	var preRows, postRows, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  count(*) FILTER (WHERE key_kind = 'pre-resolution'),
		  count(*) FILTER (WHERE key_kind = 'post-resolution'),
		  (SELECT count(*) FROM audit_events WHERE event_type = 'device.authentication.anomaly')
		FROM device_authority_admission`).Scan(&preRows, &postRows, &audits); err != nil {
		t.Fatalf("read unknown failure state: %v", err)
	}
	if preRows != 1 || postRows != 0 || audits != 0 {
		t.Fatalf("unknown failure state pre=%d post=%d audits=%d", preRows, postRows, audits)
	}
}

func TestAuthenticationFailureAuditRollbackPreservesChallengeAndBudgets(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challenge, err := NewAuthenticationChallengeService(harness.ApplicationPool(), deviceChallengeRandomSource(24, 25)).Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)})
	if err != nil {
		t.Fatalf("issue challenge: %v", err)
	}
	service := NewAuthenticationSessionService(harness.ApplicationPool(), rejectedAuthenticationAuditAppender{}, nil)
	if _, err := service.Complete(ctx, AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("audit-failure")), UnsignedBody: []byte("{}"),
	}, rejectingAuthenticationVerifier{}); !errors.Is(err, ErrDeviceAuthenticationUnavailable) {
		t.Fatalf("audit failure = %v, want generic unavailable", err)
	}
	var pending, budgets int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_authentication_challenges WHERE id = $1 AND status = 'pending'), (SELECT count(*) FROM device_authority_admission)`, challenge.ChallengeID).Scan(&pending, &budgets); err != nil {
		t.Fatalf("read audit rollback: %v", err)
	}
	if pending != 1 || budgets != 0 {
		t.Fatalf("audit rollback pending=%d budgets=%d", pending, budgets)
	}
}

func TestAuthenticationAdmissionExhaustsAtGeneratedBudgetAndSuccessNeverErasesFailures(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	challengeService := NewAuthenticationChallengeService(harness.ApplicationPool(), nil)
	sessionService := NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	for attempt := uint64(0); attempt < deviceadmission.DeviceAdmissionFailedProofAttempts; attempt++ {
		challenge, err := challengeService.Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)})
		if err != nil {
			t.Fatalf("issue challenge attempt %d: %v", attempt, err)
		}
		_, err = sessionService.Complete(ctx, AuthenticationSessionRequest{
			DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
			IdempotencyDigest: endpoint.IdempotencyDigest([]byte{byte(attempt + 1)}), UnsignedBody: []byte("{}"),
		}, rejectingAuthenticationVerifier{})
		if !errors.Is(err, ErrDeviceAuthenticationUnavailable) {
			t.Fatalf("invalid proof attempt %d = %v", attempt, err)
		}
	}
	issue := AuthenticationChallengeRequest{UnsignedBody: authenticationChallengeBody(deviceID, keyID)}
	challenge, err := challengeService.Issue(ctx, issue)
	if err != nil {
		t.Fatalf("issue next challenge: %v", err)
	}
	request := AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: []byte("next-session"), UnsignedBody: []byte("{}"),
	}
	if _, err := sessionService.Complete(ctx, request, rejectingAuthenticationVerifier{}); !errors.Is(err, ErrDeviceAdmissionExceeded) {
		t.Fatalf("invalid proof at budget = %v, want admission exceeded", err)
	}
	challenge, err = challengeService.Issue(ctx, issue)
	if err != nil {
		t.Fatalf("renew challenge: %v", err)
	}
	request.ChallengeID = challenge.ChallengeID
	request.IdempotencyDigest = []byte("renewed-session")
	verified := make(chan endpoint.ProofExpectation, 1)
	result, err := sessionService.Complete(ctx, request, acceptingAuthenticationVerifier{got: verified})
	if err != nil || result.CredentialState != endpoint.CredentialIssued || result.SessionToken == "" || result.Receipt.ChallengeID != challenge.ChallengeID {
		t.Fatalf("complete renewed session: state=%v err=%v", result.CredentialState, err)
	}
	select {
	case proof := <-verified:
		if proof.ChallengeID != challenge.ChallengeID || !bytes.Equal(proof.ChallengeDigest, challenge.ChallengeDigest) {
			t.Fatal("proof did not match renewed challenge")
		}
	default:
		t.Fatal("missing proof verification")
	}
	var minFailures, maxFailures, rows, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT min(failures), max(failures), count(*),
		(SELECT count(*) FROM audit_events WHERE event_type = 'device.authentication.anomaly')
		FROM device_authority_admission`).Scan(&minFailures, &maxFailures, &rows, &audits); err != nil {
		t.Fatalf("read exhausted budgets: %v", err)
	}
	want := int(deviceadmission.DeviceAdmissionFailedProofAttempts)
	if rows != 2 || minFailures != want || maxFailures != want || audits != want {
		t.Fatalf("budget rows=%d min=%d max=%d audits=%d", rows, minFailures, maxFailures, audits)
	}
}

func sessionRandomSource(uuidByte, tokenByte byte) *bytes.Reader {
	material := append(bytes.Repeat([]byte{uuidByte}, 16), bytes.Repeat([]byte{tokenByte}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))...)
	return bytes.NewReader(material)
}

func uuidString(value byte) string {
	bytes := bytes.Repeat([]byte{value}, 16)
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return uuid.UUID(bytes).String()
}

func TestLinuxFormulaReaderSession(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startRevocationSchema(t)
	deviceID, keyID, _, _ := seedRevocableDeviceWithEndpointInsert(ctx, t, h, uuid.NewString(),
		`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'Linux formula reader','test','active',$2,clock_timestamp(),'linux','/home/linuxbrew/.linuxbrew')`)
	raw, err := deviceauthv2.EncodeReaderCapabilityCandidateV11(deviceauthv2.ReaderCapabilityCandidateV11{
		SchemaID: deviceauthv2.ReaderCapabilityCandidateSchemaIDV11, DeviceID: deviceID, KeyID: keyID,
		ReaderCapabilities: deviceauthv2.LinuxFormulaReaderCapabilitiesV11(),
	})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := NewAuthenticationChallengeService(h.ApplicationPool(), deviceChallengeRandomSource(9, 10)).Issue(ctx, AuthenticationChallengeRequest{UnsignedBody: raw})
	if err != nil {
		t.Fatalf("issue Linux reader challenge: %v", err)
	}
	service := NewAuthenticationSessionService(h.ApplicationPool(), audit.NewPostgresAppender(), sessionRandomSource(11, 12))
	session, err := service.Complete(ctx, AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("linux-reader")),
		UnsignedBody:      []byte(`{"messageType":"proof-submission"}`),
	}, acceptingAuthenticationVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err != nil {
		t.Fatalf("complete Linux reader session: %v", err)
	}
	var readers []string
	var digest []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT s.reader_capabilities,c.body_digest FROM device_sessions s
	JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id AND c.reader_capabilities=s.reader_capabilities
	WHERE s.id=$1 AND s.status='active' AND c.status='consumed'`, session.Receipt.SessionID).Scan(&readers, &digest); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	if !deviceauthv2.ValidLinuxFormulaReaderSetV11(readers) || !bytes.Equal(digest, want[:]) {
		t.Fatal("session did not retain the authenticated Linux reader claim")
	}
}
