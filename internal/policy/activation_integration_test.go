package policy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type failingPolicyAuditAppender struct{}

func (failingPolicyAuditAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit dependency rejected the append")
}

func TestActivateCommitsSignedBaselineAndReplaysWithoutDuplicateEvidence(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	input := testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist)
	request := testActivationRequest(t, owner, 0, "activation-one", input)

	activated, err := service.Activate(ctx, request)
	if err != nil {
		t.Fatalf("Activate() error = %v", err)
	}
	if activated.Status != ActivationStatusActivated || activated.PolicyID == "" || activated.Revision != 1 || activated.ActivatedByOwnerUserID != owner.userID || activated.ActivatedAt.IsZero() {
		t.Fatalf("Activate() receipt = %#v", activated)
	}

	replayed, err := service.Activate(ctx, request)
	if err != nil {
		t.Fatalf("Activate() replay error = %v", err)
	}
	wantReplay := activated
	wantReplay.Status = ActivationStatusReplayed
	if replayed != wantReplay {
		t.Fatalf("Activate() replay = %#v, want %#v", replayed, wantReplay)
	}

	changed := testActivationRequest(t, owner, 0, "activation-one-changed", input)
	changed.idempotencyDigest = append(endpoint.IdempotencyDigest(nil), request.idempotencyDigest...)
	if _, err := service.Activate(ctx, changed); !errors.Is(err, ErrActivationConflict) {
		t.Fatalf("changed idempotency replay = %v, want conflict", err)
	}

	var baselines, receipts, roots, bundles, audits, outbox int
	var ciphertext, nonce, tag, canonical []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM policy_baselines),
		  (SELECT count(*) FROM policy_activation_receipts),
		  (SELECT count(*) FROM policy_signing_roots),
		  (SELECT count(*) FROM policy_effective_bundles),
		  (SELECT count(*) FROM audit_events WHERE event_type = 'policy.activated'),
		  (SELECT count(*) FROM outbox_events),
		  root.ciphertext, root.nonce, root.tag, baseline.canonical_payload
		FROM policy_signing_roots AS root
		JOIN policy_baselines AS baseline ON baseline.signing_epoch = root.epoch`).Scan(
		&baselines, &receipts, &roots, &bundles, &audits, &outbox, &ciphertext, &nonce, &tag, &canonical,
	); err != nil {
		t.Fatalf("read policy state: %v", err)
	}
	if baselines != 1 || receipts != 1 || roots != 1 || bundles != 1 || audits != 1 || outbox != 1 {
		t.Fatalf("rows baseline=%d receipt=%d root=%d bundles=%d audit=%d outbox=%d", baselines, receipts, roots, bundles, audits, outbox)
	}
	if len(ciphertext) == 0 || len(nonce) == 0 || len(tag) == 0 || len(canonical) == 0 {
		t.Fatal("policy custody or canonical baseline was not persisted")
	}
	var plaintextColumns int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'policy_signing_roots'
		  AND column_name IN ('private_key', 'plaintext', 'key_material')`).Scan(&plaintextColumns); err != nil {
		t.Fatalf("inspect custody columns: %v", err)
	}
	if plaintextColumns != 0 {
		t.Fatal("policy signing persistence exposes a plaintext key column")
	}
	var transport, publicKey []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT bundle.transport, root.public_key FROM policy_effective_bundles AS bundle JOIN policy_signing_roots AS root ON root.epoch = bundle.signing_epoch WHERE bundle.device_id = $1`, device.deviceID).Scan(&transport, &publicKey); err != nil {
		t.Fatalf("read activation-time device bundle: %v", err)
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(transport)
	if err != nil {
		t.Fatalf("decode activation-time device bundle: %v", err)
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision, EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt, CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength}
	if decoded.DeviceID != device.deviceID || len(decoded.Signatures) != 1 {
		t.Fatalf("activation-time bundle device/signature = %#v", decoded)
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(publicKey), decoded.Signatures[0].Signature, envelope)
	if err != nil || !verified {
		t.Fatalf("activation-time signature verified=%t error=%v", verified, err)
	}
}

func TestActivateRejectsNonAdministrativeRestrictedStaleAndCredentiallessAuthority(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	input := testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist)
	for _, test := range []struct {
		name  string
		owner policyOwnerFixture
	}{
		{name: "operator role", owner: seedPolicyOwner(ctx, t, harness, "operator", "general", true, true)},
		{name: "recovery session", owner: seedPolicyOwner(ctx, t, harness, "owner", "recovery", true, true)},
		{name: "no proof time", owner: seedPolicyOwner(ctx, t, harness, "owner", "general", false, true)},
		{name: "session with no provider identity", owner: seedPolicyOwner(ctx, t, harness, "owner", "general", true, false)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := service.Activate(ctx, testActivationRequest(t, test.owner, 0, test.name, input)); !errors.Is(err, ErrActivationForbidden) {
				t.Fatalf("Activate() = %v, want forbidden", err)
			}
		})
	}
	var baselines, roots, audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_baselines), (SELECT count(*) FROM policy_signing_roots), (SELECT count(*) FROM audit_events WHERE event_type='policy.activated')`).Scan(&baselines, &roots, &audits); err != nil {
		t.Fatal(err)
	}
	if baselines != 0 || roots != 0 || audits != 0 {
		t.Fatalf("forbidden activation committed baseline=%d roots=%d audits=%d", baselines, roots, audits)
	}
}

func TestActivateRollsBackBaselineBundlesAndEvidenceWhilePreservingEnrollmentRootWhenAuditFails(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	var initialEpoch int64
	var initialRoots int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT active_signing_epoch, (SELECT count(*) FROM policy_signing_roots) FROM policy_state WHERE singleton`).Scan(&initialEpoch, &initialRoots); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), failingPolicyAuditAppender{})
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "rollback", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("Activate() = %v, want unavailable", err)
	}
	var revision, epoch int64
	var roots, baselines, receipts, bundles, audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT state.current_baseline_revision, state.active_signing_epoch,
		 (SELECT count(*) FROM policy_signing_roots), (SELECT count(*) FROM policy_baselines),
		 (SELECT count(*) FROM policy_activation_receipts), (SELECT count(*) FROM policy_effective_bundles),
		 (SELECT count(*) FROM audit_events WHERE event_type='policy.activated'), (SELECT count(*) FROM outbox_events)
		FROM policy_state AS state WHERE singleton`).Scan(&revision, &epoch, &roots, &baselines, &receipts, &bundles, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if revision != 0 || epoch != initialEpoch || roots != initialRoots || baselines != 0 || receipts != 0 || bundles != 0 || audits != 0 || outbox != 0 {
		t.Fatalf("rollback revision=%d epoch=%d roots=%d baselines=%d receipts=%d bundles=%d audits=%d outbox=%d", revision, epoch, roots, baselines, receipts, bundles, audits, outbox)
	}
}

func TestConcurrentActivationsHaveOneRevisionWinner(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	requests := []ActivationRequest{
		testActivationRequest(t, owner, 0, "concurrent-a", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist)),
		testActivationRequest(t, owner, 0, "concurrent-b", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open)),
	}
	start := make(chan struct{})
	errs := make(chan error, len(requests))
	var wait sync.WaitGroup
	for _, request := range requests {
		request := request
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := service.Activate(ctx, request)
			errs <- err
		}()
	}
	close(start)
	wait.Wait()
	close(errs)
	var successes, conflicts int
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrActivationConflict):
			conflicts++
		default:
			t.Fatalf("concurrent Activate() error = %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent outcomes successes=%d conflicts=%d", successes, conflicts)
	}
	var baselines, bundles, audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_baselines), (SELECT count(*) FROM policy_effective_bundles), (SELECT count(*) FROM audit_events WHERE event_type='policy.activated'), (SELECT count(*) FROM outbox_events)`).Scan(&baselines, &bundles, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if baselines != 1 || bundles != 1 || audits != 1 || outbox != 1 {
		t.Fatalf("concurrent state baselines=%d bundles=%d audits=%d outbox=%d", baselines, bundles, audits, outbox)
	}
}

type policyOwnerFixture struct {
	userID    string
	sessionID string
}

type policyDeviceFixture struct {
	deviceID    string
	keyID       string
	sessionID   string
	tokenDigest endpoint.SessionTokenDigest
}

func testWrappingKeyProvider(t *testing.T) WrappingKeyProvider {
	t.Helper()
	key := sha256.Sum256([]byte("test-only policy wrapping material"))
	provider, err := NewStaticWrappingKeyProvider(1, key[:])
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func testAuthoringInput(t *testing.T, formulaAdmission protocol.EffectivePolicyAdmissionV2) AuthoringInput {
	t.Helper()
	var allowed []string
	if formulaAdmission == protocol.EffectivePolicyAdmissionV2Allowlist {
		allowed = []string{"homebrew/core/git"}
	}
	input, err := NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: formulaAdmission, Allowed: allowed},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatalf("NewAuthoringInput() error = %v", err)
	}
	return input
}

func testActivationRequest(t *testing.T, owner policyOwnerFixture, expected uint64, fingerprint string, input AuthoringInput) ActivationRequest {
	t.Helper()
	idempotency := sha256.Sum256([]byte("idempotency-" + fingerprint))
	requestFingerprint := sha256.Sum256([]byte("fingerprint-" + fingerprint))
	request, err := NewActivationRequest(owner.userID, owner.sessionID, expected, endpoint.IdempotencyDigest(idempotency[:]), endpoint.RequestFingerprint(requestFingerprint[:]), input)
	if err != nil {
		t.Fatalf("NewActivationRequest() error = %v", err)
	}
	return request
}

func seedPolicyOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, role, scope string, fresh, signedIn bool) policyOwnerFixture {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed policy user: %v", err)
	}
	token, csrf := sha256.Sum256([]byte("policy-session-"+sessionID)), sha256.Sum256([]byte("policy-csrf-"+sessionID))
	freshAt := "clock_timestamp()"
	if !fresh {
		freshAt = "'-infinity'::timestamptz"
	}
	idleSeconds := int64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds)
	absoluteSeconds := int64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds)
	statement := `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, ` + freshAt + `, clock_timestamp(), clock_timestamp(), clock_timestamp() + make_interval(secs => $6), clock_timestamp() + make_interval(secs => $7))`
	if _, err := harness.ApplicationPool().Exec(ctx, statement, sessionID, userID, scope, token[:], csrf[:], idleSeconds, absoluteSeconds); err != nil {
		t.Fatalf("seed policy session: %v", err)
	}
	// Only a general session can carry a sign-in.
	switch {
	case signedIn && scope == "general":
		testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	case signedIn:
		testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), userID)
	}
	return policyOwnerFixture{userID: userID, sessionID: sessionID}
}

func seedPolicyEnrollment(ctx context.Context, t *testing.T, harness *testdb.Harness, approvingOwnerID string) policyDeviceFixture {
	t.Helper()
	seedTestPolicySigningRoot(ctx, t, harness)
	deviceID, keyID, sessionID, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	tokenDigest := sha256.Sum256([]byte("policy-device-session-" + sessionID))
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at) VALUES ($1, $2, 'test', 'active', $3, clock_timestamp())`, deviceID, "Policy activation endpoint "+deviceID, approvingOwnerID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("policy-device-key-"+keyID)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, platform, homebrew_prefix, purpose, status, issued_at, expires_at) VALUES ($1, $2, $3, $4, $5, 'macos', '/opt/homebrew', 'claim-consumption', 'pending', clock_timestamp(), clock_timestamp() + make_interval(secs => $6))`, challengeID, deviceID, keyID, []byte("policy-challenge"), []byte("policy-body"), int64(deviceauthv2.DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(), clock_timestamp() + make_interval(secs => $6), clock_timestamp() + make_interval(secs => $7))`, sessionID, deviceID, keyID, challengeID, tokenDigest[:], int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds), int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
			return err
		}
		if err := recordTestEnrollmentPolicyBootstrap(ctx, t, tx, rawPolicyEnrollmentFixture{deviceID: deviceID, keyID: keyID, sessionID: sessionID, challengeID: challengeID, tokenDigest: tokenDigest[:]}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE device_authentication_challenges SET status='consumed', consumed_at=clock_timestamp() WHERE id=$1`, challengeID); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed policy enrollment: %v", err)
	}
	return policyDeviceFixture{deviceID: deviceID, keyID: keyID, sessionID: sessionID, tokenDigest: endpoint.SessionTokenDigest(tokenDigest[:])}
}

func seedTestPolicySigningRoot(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	service := NewService(nil, testWrappingKeyProvider(t), nil)
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := policydb.New(tx)
		instanceRow, err := queries.LockPolicyInstance(ctx)
		if err != nil {
			return err
		}
		instanceID, _, err := policyInstance(instanceRow)
		if err != nil {
			return err
		}
		state, err := queries.LockPolicyState(ctx)
		if err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		_, err = service.activeSigningRoot(ctx, queries, instanceID, state.ActiveSigningEpoch, now)
		return err
	}); err != nil {
		t.Fatalf("seed policy signing root: %v", err)
	}
}

// startPolicySchema returns a harness holding the policy fragment subset with
// its device group stand-in, built without the migration ledger, on its own
// clone of the binary's template, with the test public origin bound.
func startPolicySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	harness := startCompletePolicySchema(t)
	if _, err := harness.MigrationPool().Exec(context.Background(), `UPDATE brewmdm_instance_identity SET agent_origin = 'https://control.example.test' WHERE singleton;
		-- The shared enrolment seed names neither column.
		ALTER TABLE managed_endpoints ALTER COLUMN platform SET DEFAULT 'macos', ALTER COLUMN homebrew_prefix SET DEFAULT '/opt/homebrew'`); err != nil {
		t.Fatalf("prepare policy schema: %v", err)
	}
	return harness
}

func TestGroupSelectorConflictReadDoesNotTreatStorageFailureAsNoConflict(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	selector := Selector{Kind: SelectorGroup, GroupID: uuid.NewString(), GroupRevision: 1, GroupPriority: 1}
	read := func() (*SelectorConflictError, error) {
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return findGroupSelectorConflict(ctx, tx, selector)
	}
	if conflict, err := read(); conflict != nil || err != nil {
		t.Fatalf("empty conflict read returned conflict=%v err=%v", conflict, err)
	}
	// The prepared statement has a row description, but PostgreSQL rejects
	// execution. pgx reports the failure while consuming rows.
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE SELECT ON policy_scoped_activations FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if conflict, err := read(); conflict != nil || !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("failed conflict read returned conflict=%v err=%v, want unavailable", conflict, err)
	}
}

func assertPolicyTimeBetween(t *testing.T, value, before, after time.Time) {
	t.Helper()
	if value.Before(before) || value.After(after) {
		t.Fatalf("PostgreSQL time %s is outside [%s, %s]", value, before, after)
	}
}
