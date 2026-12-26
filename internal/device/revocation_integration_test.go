package device

import (
	"context"
	"crypto/sha256"
	"errors"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type failingRevocationAppender struct{ err error }

func (appender failingRevocationAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return appender.err
}

type failingAuthorityTerminalizer struct{ err error }

func (terminalizer failingAuthorityTerminalizer) TerminalizeAuthorityTx(context.Context, pgx.Tx, command.AuthorityTerminalization) error {
	return terminalizer.err
}

func TestOwnerRevocationAtomicallyTerminatesAuthorityAndReplaysOneReceipt(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, sessionID, challengeID := seedRevocableDevice(ctx, t, harness)
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	request := OwnerRevocationRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceID: deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("owner-revocation-idempotency")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-revocation-request")),
	}

	issued, err := service.Revoke(ctx, request)
	if err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}
	if issued.DeviceID != deviceID || issued.KeyID != keyID || issued.Generation != 1 || issued.AuthorityVersion != 2 || issued.State != "revoked" || issued.InstanceID == "" || issued.RevokedAt.IsZero() {
		t.Fatalf("receipt = %#v", issued)
	}
	var authorityVersion int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT authority_version FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&authorityVersion); err != nil {
		t.Fatalf("read authority version: %v", err)
	}
	if authorityVersion != issued.AuthorityVersion {
		t.Fatalf("stored authority version = %d, want receipt %d", authorityVersion, issued.AuthorityVersion)
	}
	assertRevokedAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)

	replayed, err := service.Revoke(ctx, request)
	if err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if replayed != issued {
		t.Fatalf("replayed receipt = %#v, want %#v", replayed, issued)
	}
	changed := request
	changed.RequestFingerprint = endpoint.RequestFingerprint([]byte("changed"))
	if _, err := service.Revoke(ctx, changed); !errors.Is(err, ErrDeviceRevocationConflict) {
		t.Fatalf("changed replay = %v, want conflict", err)
	}
	var events, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type = 'device.authority.revoked'), (SELECT count(*) FROM outbox_events)`).Scan(&events, &outbox); err != nil {
		t.Fatalf("read fixed evidence: %v", err)
	}
	if events != 1 || outbox != 1 {
		t.Fatalf("evidence events=%d outbox=%d, want one each", events, outbox)
	}
}

func TestOwnerRevocationTerminalizesEveryLiveOperationTarget(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, _, _ := seedRevocableDevice(ctx, t, harness)
	operationIDs := seedLiveOperationTargets(ctx, t, harness, owner.UserID, deviceID, keyID)
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	request := OwnerRevocationRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceID: deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("terminalize-live-operation-targets")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("terminalize-live-operation-targets")),
	}

	if _, err := service.Revoke(ctx, request); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}
	for operationID, priorState := range operationIDs {
		var targetState string
		var terminalAt *time.Time
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state, terminal_at FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, operationID, deviceID).Scan(&targetState, &terminalAt); err != nil {
			t.Fatalf("read %s target: %v", priorState, err)
		}
		if targetState != "target-authority-revoked" || terminalAt == nil || terminalAt.IsZero() {
			t.Fatalf("%s target=%s terminalAt=%s", priorState, targetState, terminalAt)
		}
		if priorState == "queued" {
			continue
		}
		var attemptState, disposition string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state, terminal_disposition FROM operation_delivery_attempts WHERE operation_id=$1 AND endpoint_id=$2`, operationID, deviceID).Scan(&attemptState, &disposition); err != nil {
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
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='device.authority.revoked'), (SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal'), (SELECT count(*) FROM outbox_events)`).Scan(&auditEvents, &targetAuditEvents, &outboxEvents); err != nil {
		t.Fatalf("read revocation evidence: %v", err)
	}
	if auditEvents != 1 || targetAuditEvents != len(operationIDs) || outboxEvents != 1+len(operationIDs) {
		t.Fatalf("revocation evidence audit=%d targetAudit=%d outbox=%d", auditEvents, targetAuditEvents, outboxEvents)
	}
}

func TestOwnerRevocationRollsBackAuthorityAndOperationStateWhenTerminalizationFails(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, sessionID, challengeID := seedRevocableDevice(ctx, t, harness)
	operationIDs := seedLiveOperationTargets(ctx, t, harness, owner.UserID, deviceID, keyID)
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), failingAuthorityTerminalizer{err: errors.New("terminalizer unavailable")})
	request := OwnerRevocationRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceID: deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("terminalization-failure-rollback")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("terminalization-failure-rollback")),
	}

	if _, err := service.Revoke(ctx, request); !errors.Is(err, ErrDeviceRevocationUnavailable) {
		t.Fatalf("Revoke() error = %v, want unavailable", err)
	}
	assertActiveAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)
	for operationID, state := range operationIDs {
		var actual string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, operationID, deviceID).Scan(&actual); err != nil {
			t.Fatalf("read %s target: %v", state, err)
		}
		if actual != state {
			t.Fatalf("target state=%s, want %s", actual, state)
		}
	}
	var auditEvents, outboxEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM outbox_events)`).Scan(&auditEvents, &outboxEvents); err != nil {
		t.Fatalf("read rollback evidence: %v", err)
	}
	if auditEvents != 0 || outboxEvents != 0 {
		t.Fatalf("rollback evidence audit=%d outbox=%d", auditEvents, outboxEvents)
	}
}

func TestOwnerRevocationRejectsNonOwnerAndRollsBackOnAuditFailure(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	admin := seedRevocationOwner(ctx, t, harness, "admin")
	deviceID, keyID, sessionID, challengeID := seedRevocableDevice(ctx, t, harness)
	request := OwnerRevocationRequest{OwnerUserID: admin.UserID, SessionID: admin.ID, DeviceID: deviceID, IdempotencyDigest: endpoint.IdempotencyDigest([]byte("not-owner")), RequestFingerprint: endpoint.RequestFingerprint([]byte("not-owner"))}
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	if _, err := service.Revoke(ctx, request); !errors.Is(err, ErrDeviceRevocationForbidden) {
		t.Fatalf("non-owner Revoke() = %v, want forbidden", err)
	}
	assertActiveAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)

	owner := seedRevocationOwner(ctx, t, harness, "owner")
	request.OwnerUserID, request.SessionID = owner.UserID, owner.ID
	service = NewOwnerRevocationService(harness.ApplicationPool(), failingRevocationAppender{err: errors.New("audit unavailable")}, command.NewStore(harness.ApplicationPool()))
	if _, err := service.Revoke(ctx, request); !errors.Is(err, ErrDeviceRevocationUnavailable) {
		t.Fatalf("audit failure Revoke() = %v, want unavailable", err)
	}
	assertActiveAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)
}

func TestAnyActiveOwnerCanRevokeAfterApprovingOwnerDeletion(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	approvingOwner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, sessionID, challengeID := seedRevocableDeviceForApprover(ctx, t, harness, approvingOwner.UserID)
	claimID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_enrollment_claims (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, 'Approved Mac', 'test', 'system-keychain-root-helper/v1', 'approved', clock_timestamp(), clock_timestamp() + interval '1 hour')`, claimID, uuid.NewString(), uuid.NewString(), []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint")); err != nil {
		t.Fatalf("seed approved claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_enrollment_approvals (receipt_id, claim_id, owner_user_id, decision, decided_at, idempotency_digest, request_fingerprint) VALUES ($1, $2, $3, 'approved', clock_timestamp(), $4, $5)`, uuid.NewString(), claimID, approvingOwner.UserID, []byte("approval-idempotency"), []byte("approval-request")); err != nil {
		t.Fatalf("seed approval attribution: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at) VALUES ('device.enrollment.approved', $1, $2, clock_timestamp())`, approvingOwner.UserID, claimID); err != nil {
		t.Fatalf("seed approval audit evidence: %v", err)
	}
	for _, statement := range []string{
		`DELETE FROM sessions WHERE user_id = $1`,
		`DELETE FROM oidc_identities WHERE user_id = $1`,
		`DELETE FROM access_assignments WHERE user_id = $1`,
		`DELETE FROM users WHERE id = $1`,
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement, approvingOwner.UserID); err != nil {
			t.Fatalf("delete approving Owner without deleting attribution: %v", err)
		}
	}

	activeOwner := seedRevocationOwner(ctx, t, harness, "owner")
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	request := OwnerRevocationRequest{
		OwnerUserID: activeOwner.UserID, SessionID: activeOwner.ID, DeviceID: deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("different-owner-revocation")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("different-owner-revocation")),
	}
	if _, err := service.Revoke(ctx, request); err != nil {
		t.Fatalf("different active Owner Revoke() error = %v", err)
	}
	assertRevokedAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)
	var recordedApprover string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT enrollment_approving_owner_user_id::text FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&recordedApprover); err != nil {
		t.Fatalf("read approving Owner attribution: %v", err)
	}
	if recordedApprover != approvingOwner.UserID {
		t.Fatalf("approving Owner attribution = %q, want deleted Owner %q", recordedApprover, approvingOwner.UserID)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET enrollment_approving_owner_user_id = $2 WHERE id = $1`, deviceID, activeOwner.UserID); err == nil {
		t.Fatal("application role rewrote immutable approving Owner attribution")
	}
}

func TestOwnerRevocationReplayFailsClosedOnCorruptStoredReceipt(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, _, _, _ := seedRevocableDevice(ctx, t, harness)
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	request := OwnerRevocationRequest{
		OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceID: deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("corrupt-receipt-replay")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("corrupt-receipt-replay")),
	}
	if _, err := service.Revoke(ctx, request); err != nil {
		t.Fatalf("initial Revoke() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authority_receipts SET receipt = jsonb_set(receipt, '{authorityVersion}', '0'::jsonb) WHERE idempotency_digest = $1`, []byte(request.IdempotencyDigest)); err != nil {
		t.Fatalf("corrupt stored receipt: %v", err)
	}
	if _, err := service.Revoke(ctx, request); !errors.Is(err, ErrDeviceRevocationUnavailable) {
		t.Fatalf("corrupt receipt replay = %v, want unavailable", err)
	}
}

func TestOwnerRevocationConcurrentRequestsHaveOneCommittedTransition(t *testing.T) {
	t.Parallel()
	harness := startRevocationSchema(t)
	ctx := context.Background()
	owner := seedRevocationOwner(ctx, t, harness, "owner")
	deviceID, keyID, sessionID, challengeID := seedRevocableDevice(ctx, t, harness)
	service := NewOwnerRevocationService(harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(harness.ApplicationPool()))
	request := OwnerRevocationRequest{OwnerUserID: owner.UserID, SessionID: owner.ID, DeviceID: deviceID, IdempotencyDigest: endpoint.IdempotencyDigest([]byte("concurrent-owner-revocation")), RequestFingerprint: endpoint.RequestFingerprint([]byte("concurrent-owner-revocation"))}
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := service.Revoke(ctx, request)
			errs <- err
		}()
	}
	close(start)
	wait.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Revoke() = %v", err)
		}
	}
	assertRevokedAuthority(ctx, t, harness, deviceID, keyID, sessionID, challengeID)
}

// startRevocationSchema returns a harness with the full schema. Owner
// retirement now ends a device's directory assignment, and that fragment's
// audit constraints span the whole schema, so a hand-picked subset no longer
// applies.
func startRevocationSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedLiveOperationTargets(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, deviceID, keyID string) map[string]string {
	t.Helper()
	var keyFingerprint []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT key_fingerprint FROM device_keys WHERE id=$1`, keyID).Scan(&keyFingerprint); err != nil {
		t.Fatalf("read active key fingerprint: %v", err)
	}
	states := []string{"queued", "offered", "acknowledged", "running"}
	result := make(map[string]string, len(states))
	for _, state := range states {
		operationID := uuid.NewString()
		requestDigest := sha256.Sum256([]byte("request-" + state))
		snapshotDigest := sha256.Sum256([]byte("snapshot-" + state))
		policyDigest := sha256.Sum256([]byte("policy-" + state))
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operations (id, creator_kind, creator_user_id, command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at) VALUES ($1,'console-user',$2,'homebrew-install','formula',$3,$4,$5,$6,$7,1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, operationID, ownerID, "formula-"+state, snapshotDigest[:], []byte(`{}`), requestDigest[:], []byte(`{}`)); err != nil {
			t.Fatalf("seed %s operation: %v", state, err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at) VALUES ($1,$2,$3,$4,1,1,$5,'queued',clock_timestamp(),clock_timestamp())`, operationID, deviceID, keyID, keyFingerprint, policyDigest[:]); err != nil {
			t.Fatalf("seed %s target: %v", state, err)
		}
		if state != "queued" {
			attemptID := uuid.NewString()
			acknowledged := state == "acknowledged" || state == "running"
			started := state == "running"
			offerDigest := sha256.Sum256([]byte("offer-" + state))
			journalDigest := sha256.Sum256([]byte("journal-" + state))
			preStateDigest := sha256.Sum256([]byte("pre-state-" + state))
			policyEnvelopeDigest := sha256.Sum256([]byte("envelope-" + state))
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_delivery_attempts (id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES ($1,$2,$3,1,$4,$5,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour')`, attemptID, operationID, deviceID, offerDigest[:], []byte(`{}`)); err != nil {
				t.Fatalf("seed %s delivery attempt: %v", state, err)
			}
			if acknowledged {
				if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_acknowledgements (delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,journal_digest,acknowledged_at) VALUES ($1,$2,$3,$4,$5,$6,$6,$5,clock_timestamp())`, attemptID, operationID, deviceID, offerDigest[:], journalDigest[:], []byte(`{}`)); err != nil {
					t.Fatalf("acknowledge %s delivery attempt: %v", state, err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE operation_delivery_attempts SET state='acknowledged' WHERE id=$1`, attemptID); err != nil {
					t.Fatalf("transition %s delivery attempt to acknowledged: %v", state, err)
				}
			}
			if started {
				if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_starts (delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,pre_state_digest,policy_effective_revision,policy_envelope_digest,started_at) VALUES ($1,$2,$3,$4,$5,$6,$6,$7,1,$8,clock_timestamp())`, attemptID, operationID, deviceID, offerDigest[:], journalDigest[:], []byte(`{}`), preStateDigest[:], policyEnvelopeDigest[:]); err != nil {
					t.Fatalf("start %s delivery attempt: %v", state, err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE operation_delivery_attempts SET state='running' WHERE id=$1`, attemptID); err != nil {
					t.Fatalf("transition %s delivery attempt to running: %v", state, err)
				}
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE operation_targets SET state=$3,current_delivery_attempt_id=$4 WHERE operation_id=$1 AND endpoint_id=$2`, operationID, deviceID, state, attemptID); err != nil {
				t.Fatalf("activate %s target: %v", state, err)
			}
		}
		result[operationID] = state
	}
	return result
}

func seedRevocationOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token, csrf := sha256.Sum256([]byte("revocation-token-"+sessionID)), sha256.Sum256([]byte("revocation-csrf-"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedRevocableDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) (deviceID, keyID, sessionID, challengeID string) {
	return seedRevocableDeviceForApprover(ctx, t, harness, uuid.NewString())
}

func seedRevocableDeviceForApprover(ctx context.Context, t *testing.T, harness *testdb.Harness, approvingOwnerID string) (deviceID, keyID, sessionID, challengeID string) {
	t.Helper()
	return seedRevocableDeviceWithEndpointInsert(ctx, t, harness, approvingOwnerID, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1::uuid, 'Revocation endpoint ' || $1::uuid::text, 'test', 'active', $2, clock_timestamp(), 'macos', '/opt/homebrew')`)
}

// seedRevocableDeviceInRotationSchema uses the historical rotation fixture,
// which leaves the endpoint platform and prefix unset: one of its fragment
// subsets has no such columns.
func seedRevocableDeviceInRotationSchema(ctx context.Context, t *testing.T, harness *testdb.Harness, approvingOwnerID string) (deviceID, keyID, sessionID, challengeID string) {
	t.Helper()
	return seedRevocableDeviceWithEndpointInsert(ctx, t, harness, approvingOwnerID, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at) VALUES ($1::uuid, 'Revocation endpoint ' || $1::uuid::text, 'test', 'active', $2, clock_timestamp())`)
}

func seedRevocableDeviceWithEndpointInsert(ctx context.Context, t *testing.T, harness *testdb.Harness, approvingOwnerID, endpointInsert string) (deviceID, keyID, sessionID, challengeID string) {
	t.Helper()
	deviceID, keyID, sessionID, challengeID = uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, endpointInsert, deviceID, approvingOwnerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("revocation-key")); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`, challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	tokenDigest := sha256.Sum256([]byte("revocation-session-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, sessionID, deviceID, keyID, challengeID, tokenDigest[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return deviceID, keyID, sessionID, challengeID
}

func assertActiveAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, keyID, sessionID, challengeID string) {
	t.Helper()
	var endpointStatus, keyStatus, sessionStatus, challengeStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT endpoint.status, key_record.status, session.status, challenge.status FROM managed_endpoints endpoint JOIN device_keys key_record ON key_record.id = $2 JOIN device_sessions session ON session.id = $3 JOIN device_authentication_challenges challenge ON challenge.id = $4 WHERE endpoint.id = $1`, deviceID, keyID, sessionID, challengeID).Scan(&endpointStatus, &keyStatus, &sessionStatus, &challengeStatus); err != nil {
		t.Fatalf("read active authority: %v", err)
	}
	if endpointStatus != "active" || keyStatus != "active" || sessionStatus != "active" || challengeStatus != "pending" {
		t.Fatalf("authority statuses endpoint=%s key=%s session=%s challenge=%s", endpointStatus, keyStatus, sessionStatus, challengeStatus)
	}
}

func assertRevokedAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, keyID, sessionID, challengeID string) {
	t.Helper()
	var endpointStatus, keyStatus, sessionStatus, challengeStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT endpoint.status, key_record.status, session.status, challenge.status FROM managed_endpoints endpoint JOIN device_keys key_record ON key_record.id = $2 JOIN device_sessions session ON session.id = $3 JOIN device_authentication_challenges challenge ON challenge.id = $4 WHERE endpoint.id = $1`, deviceID, keyID, sessionID, challengeID).Scan(&endpointStatus, &keyStatus, &sessionStatus, &challengeStatus); err != nil {
		t.Fatalf("read revoked authority: %v", err)
	}
	if endpointStatus != "revoked" || keyStatus != "revoked" || sessionStatus != "revoked" || challengeStatus != "replaced" {
		t.Fatalf("authority statuses endpoint=%s key=%s session=%s challenge=%s", endpointStatus, keyStatus, sessionStatus, challengeStatus)
	}
}
