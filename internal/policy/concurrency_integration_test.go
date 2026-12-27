package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestEnrollmentCommitmentLinearizesWithPolicyActivation(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	request := testActivationRequest(t, owner, 0, "enrollment-commitment-activation-race", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))
	start := make(chan struct{})
	var commitmentEpoch *int64
	var commitmentErr, activationErr error
	var activation ActivationReceipt
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		commitmentErr = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			commitmentEpoch, commitmentErr = service.LockEnrollmentPolicyCommitment(ctx, tx)
			return commitmentErr
		})
	}()
	go func() {
		defer wait.Done()
		<-start
		activation, activationErr = service.Activate(ctx, request)
	}()
	close(start)
	wait.Wait()
	if commitmentErr != nil || activationErr != nil || commitmentEpoch == nil || *commitmentEpoch <= 0 {
		t.Fatalf("commitment epoch=%v error=%v activation=%#v error=%v", commitmentEpoch, commitmentErr, activation, activationErr)
	}
	var activeEpoch, baselineEpoch int64
	var roots int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state.active_signing_epoch, baseline.signing_epoch, (SELECT count(*) FROM policy_signing_roots) FROM policy_state AS state JOIN policy_baselines AS baseline ON baseline.revision=state.current_baseline_revision WHERE state.singleton`).Scan(&activeEpoch, &baselineEpoch, &roots); err != nil {
		t.Fatal(err)
	}
	if activeEpoch != baselineEpoch || roots != 1 || activeEpoch != *commitmentEpoch {
		t.Fatalf("serialized policy authority commitment=%v active=%d baseline=%d roots=%d", commitmentEpoch, activeEpoch, baselineEpoch, roots)
	}
}

func TestActivationLinearizesAgainstOwnerDisable(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	request := testActivationRequest(t, owner, 0, "owner-disable-race", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))
	start := make(chan struct{})
	var activation ActivationReceipt
	var activationErr, disableErr error
	var disabledAt time.Time
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		activation, activationErr = service.Activate(ctx, request)
	}()
	go func() {
		defer wait.Done()
		<-start
		disableErr = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var lockedUserID string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1 FOR UPDATE`, owner.userID).Scan(&lockedUserID); err != nil {
				return err
			}
			if lockedUserID != owner.userID {
				return errors.New("disable locked an unexpected Owner")
			}
			return tx.QueryRow(ctx, `UPDATE users SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1 RETURNING disabled_at`, owner.userID).Scan(&disabledAt)
		})
	}()
	close(start)
	wait.Wait()
	if disableErr != nil {
		t.Fatalf("disable Owner: %v", disableErr)
	}
	var baselines int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_baselines`).Scan(&baselines); err != nil {
		t.Fatal(err)
	}
	switch {
	case activationErr == nil:
		if baselines != 1 || activation.ActivatedAt.After(disabledAt) {
			t.Fatalf("activation committed outside authority order baselines=%d activated=%s disabled=%s", baselines, activation.ActivatedAt, disabledAt)
		}
	case errors.Is(activationErr, ErrActivationForbidden):
		if baselines != 0 {
			t.Fatalf("forbidden activation committed %d baselines", baselines)
		}
	default:
		t.Fatalf("activation/disable race error = %v", activationErr)
	}
}

func TestBootstrapLinearizesAgainstSessionRevocation(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	start := make(chan struct{})
	var bootstrapErr, revokeErr error
	var revokedAt time.Time
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		<-start
		_, bootstrapErr = service.Bootstrap(ctx, device.tokenDigest)
	}()
	go func() {
		defer wait.Done()
		<-start
		revokeErr = harness.ApplicationPool().QueryRow(ctx, `UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE id=$1 RETURNING revoked_at`, device.sessionID).Scan(&revokedAt)
	}()
	close(start)
	wait.Wait()
	if revokeErr != nil {
		t.Fatalf("revoke device session: %v", revokeErr)
	}
	var issuedAt *time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT issued_at FROM policy_bootstrap_entitlements WHERE device_id=$1`, device.deviceID).Scan(&issuedAt); err != nil {
		t.Fatal(err)
	}
	switch {
	case bootstrapErr == nil:
		if issuedAt == nil {
			t.Fatalf("successful bootstrap did not persist issued_at")
		}
	case errors.Is(bootstrapErr, ErrPolicyUnauthorized):
		if issuedAt != nil {
			t.Fatalf("unauthorized bootstrap persisted issued_at=%s", issuedAt)
		}
	default:
		t.Fatalf("bootstrap/revocation race error = %v", bootstrapErr)
	}
}

// policyPauseAfter pauses the first statement matching text right after it
// returns, while the transaction still holds every lock that statement took.
type policyPauseAfter struct {
	text    string
	once    sync.Once
	reached chan struct{}
	release chan struct{}
	opened  sync.Once
}

type policyPauseAfterKey struct{}

func newPolicyPauseAfter(text string) *policyPauseAfter {
	return &policyPauseAfter{text: text, reached: make(chan struct{}), release: make(chan struct{})}
}

func (p *policyPauseAfter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, p.text) {
		return context.WithValue(ctx, policyPauseAfterKey{}, true)
	}
	return ctx
}

func (p *policyPauseAfter) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil || ctx.Value(policyPauseAfterKey{}) != true {
		return
	}
	p.once.Do(func() {
		close(p.reached)
		select {
		case <-p.release:
		case <-ctx.Done():
		}
	})
}

func (p *policyPauseAfter) open() {
	p.opened.Do(func() { close(p.release) })
}

// Regression for #126: two different devices fetching effective policy must not
// queue behind each other on policy_state or policy_signing_roots. Device A is
// paused after acquiring both locks; device B must complete within 5 seconds.
func TestConcurrentEffectiveFetchesDoNotQueueBehindPolicyAndRootLocks(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := startPolicySchema(t)
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	deviceA := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	deviceB := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	keys := testWrappingKeyProvider(t)
	service := NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "concurrent-fetch-shared", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}

	pause := newPolicyPauseAfter("FROM policy_signing_roots")
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = pause
	pausedPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pausedPool.Close)

	type fetchOutcome struct {
		transport []byte
		err       error
	}
	pausedService := NewService(pausedPool, keys, audit.NewPostgresAppender())
	doneA := make(chan fetchOutcome, 1)
	go func() {
		transport, err := pausedService.Effective(ctx, deviceA.tokenDigest)
		doneA <- fetchOutcome{transport: transport, err: err}
	}()
	drained := false
	defer func() {
		pause.open()
		if !drained {
			<-doneA
		}
	}()

	select {
	case <-pause.reached:
	case got := <-doneA:
		drained = true
		t.Fatalf("device A Effective() returned before acquiring policy and signing-root locks: err=%v", got.err)
	case <-ctx.Done():
		t.Fatalf("device A Effective() did not reach signing-root lock: %v", ctx.Err())
	}

	fetchCtx, fetchCancel := context.WithTimeout(ctx, 5*time.Second)
	defer fetchCancel()
	transportB, err := service.Effective(fetchCtx, deviceB.tokenDigest)
	if err != nil {
		t.Fatalf("device B Effective() while device A holds policy and root locks = %v (ctx=%v), want completion within 5s", err, fetchCtx.Err())
	}
	decodedB, err := protocol.DecodeEffectivePolicyTransportV2(transportB)
	if err != nil || decodedB.DeviceID != deviceB.deviceID || decodedB.BaselineRevision != 1 {
		t.Fatalf("device B decoded bundle = %#v, err=%v", decodedB, err)
	}

	pause.open()
	gotA := <-doneA
	drained = true
	if gotA.err != nil {
		t.Fatalf("device A Effective() after release = %v", gotA.err)
	}
	decodedA, err := protocol.DecodeEffectivePolicyTransportV2(gotA.transport)
	if err != nil || decodedA.DeviceID != deviceA.deviceID || decodedA.BaselineRevision != 1 {
		t.Fatalf("device A decoded bundle = %#v, err=%v", decodedA, err)
	}
}

func waitPolicyLockWaiters(ctx context.Context, t *testing.T, harness *testdb.Harness, want int, early func() string) {
	t.Helper()
	for {
		if msg := early(); msg != "" {
			t.Fatal(msg)
		}
		var waiting int
		if err := harness.AdminPool().QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("policy lock waiters = %d, want >= %d: %v", waiting, want, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Regression for #126: PostgreSQL grants FOR SHARE ahead of a waiting FOR
// UPDATE, so overlapping device fetches would starve an activation without the
// advisory fairness gate. Device A holds the shared policy lock, activation
// queues behind it, and device B arrives afterwards: B must queue behind
// activation and observe the new revision only after activation commits.
func TestPolicyStateWritersAreNotStarvedBySharedReaders(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := startPolicySchema(t)
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	deviceA := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	deviceB := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	keys := testWrappingKeyProvider(t)
	service := NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "starvation-rev-1", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}

	pauseA := newPolicyPauseAfter("FROM policy_signing_roots")
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = pauseA
	pausedPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pausedPool.Close)

	type fetchOutcome struct {
		transport []byte
		err       error
	}
	type activateOutcome struct {
		receipt ActivationReceipt
		err     error
	}
	pausedService := NewService(pausedPool, keys, audit.NewPostgresAppender())
	doneA := make(chan fetchOutcome, 1)
	go func() {
		transport, err := pausedService.Effective(ctx, deviceA.tokenDigest)
		doneA <- fetchOutcome{transport: transport, err: err}
	}()
	drainedA := false
	defer func() {
		pauseA.open()
		if !drainedA {
			<-doneA
		}
	}()

	select {
	case <-pauseA.reached:
	case got := <-doneA:
		drainedA = true
		t.Fatalf("device A Effective() returned before holding shared policy lock: err=%v", got.err)
	case <-ctx.Done():
		t.Fatalf("device A Effective() did not reach signing-root lock: %v", ctx.Err())
	}

	activated := make(chan activateOutcome, 1)
	go func() {
		receipt, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "starvation-rev-2", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open)))
		activated <- activateOutcome{receipt: receipt, err: err}
	}()
	drainedAct := false
	defer func() {
		pauseA.open()
		if !drainedAct {
			<-activated
		}
	}()

	waitPolicyLockWaiters(ctx, t, harness, 1, func() string {
		select {
		case got := <-activated:
			drainedAct = true
			return fmt.Sprintf("activation returned while device A still held shared policy_state lock: receipt=%+v err=%v", got.receipt, got.err)
		default:
			return ""
		}
	})

	doneB := make(chan fetchOutcome, 1)
	go func() {
		transport, err := service.Effective(ctx, deviceB.tokenDigest)
		doneB <- fetchOutcome{transport: transport, err: err}
	}()
	drainedB := false
	defer func() {
		pauseA.open()
		if !drainedB {
			<-doneB
		}
	}()

	waitPolicyLockWaiters(ctx, t, harness, 2, func() string {
		select {
		case got := <-doneB:
			drainedB = true
			if got.err != nil {
				return "device B fetch arriving after a waiting activation returned early with error: " + got.err.Error()
			}
			return "device B fetch arriving after a waiting activation was admitted ahead of it: overlapping readers starve writers"
		default:
			return ""
		}
	})

	pauseA.open()
	gotA := <-doneA
	drainedA = true
	if gotA.err != nil {
		t.Fatalf("device A Effective() = %v", gotA.err)
	}
	decodedA, err := protocol.DecodeEffectivePolicyTransportV2(gotA.transport)
	if err != nil || decodedA.BaselineRevision != 1 {
		t.Fatalf("device A decoded bundle = %#v, err=%v, want revision 1", decodedA, err)
	}

	gotAct := <-activated
	drainedAct = true
	if gotAct.err != nil || gotAct.receipt.Revision != 2 {
		t.Fatalf("Activate() = %#v, err=%v, want revision 2", gotAct.receipt, gotAct.err)
	}

	gotB := <-doneB
	drainedB = true
	if gotB.err != nil {
		t.Fatalf("device B Effective() = %v", gotB.err)
	}
	decodedB, err := protocol.DecodeEffectivePolicyTransportV2(gotB.transport)
	if err != nil || decodedB.BaselineRevision != 2 {
		t.Fatalf("device B was admitted before waiting activation committed: revision=%d err=%v, want revision 2", decodedB.BaselineRevision, err)
	}
}

// Regression for #126 (hazard 5): once a signing root exists, enrolment takes
// policy_state in shared mode. Key rotation takes policy_state exclusively and
// must still wait for an in-flight enrolment to commit so every Mac on the old
// key is counted.
func TestKeyRotationCountsConcurrentEnrolment(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := startKeyChangeSchema(t)
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	keys := testWrappingKeyProvider(t)
	service := NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender())
	// Seed one enrolled Mac so epoch 1 exists and later enrolments take the
	// shared lock path.
	seedPolicyEnrollment(ctx, t, harness, owner.userID)

	pauseEnrol := newPolicyPauseAfter("LockPolicyStateShared")
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = pauseEnrol
	pausedPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pausedPool.Close)

	enrolling := newPolicyEnrollmentFixture()
	pausedService := NewService(nil, keys, nil)
	enrolDone := make(chan error, 1)
	go func() {
		enrolDone <- store.WithTx(ctx, pausedPool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			epoch, err := pausedService.LockEnrollmentPolicyCommitment(ctx, tx)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES ($1::uuid,'Policy enrollment endpoint ' || $1::uuid::text,'test','active',$2,clock_timestamp())`, enrolling.deviceID, owner.userID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, enrolling.keyID, enrolling.deviceID, []byte("raw-policy-key-"+enrolling.keyID)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,platform,homebrew_prefix,purpose,status,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,'macos','/opt/homebrew','claim-consumption','pending',clock_timestamp(),clock_timestamp() + make_interval(secs => $6))`, enrolling.challengeID, enrolling.deviceID, enrolling.keyID, []byte("raw-policy-challenge"), []byte("raw-policy-body"), int64(deviceauthv2.DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp() + make_interval(secs => $6),clock_timestamp() + make_interval(secs => $7))`, enrolling.sessionID, enrolling.deviceID, enrolling.keyID, enrolling.challengeID, enrolling.tokenDigest, int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds), int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
				return err
			}
			var authorityVersion int64
			if err := tx.QueryRow(ctx, `SELECT authority_version FROM managed_endpoints WHERE id=$1`, enrolling.deviceID).Scan(&authorityVersion); err != nil {
				return err
			}
			if _, err := pausedService.RecordEnrollmentPolicyBootstrap(ctx, tx, enrolling.deviceID, enrolling.keyID, enrolling.sessionID, endpoint.EnrollmentPolicyCommitment{
				DeviceAuthorityVersion: authorityVersion,
				ExpectedPolicyKeyEpoch: epoch,
			}); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE device_authentication_challenges SET status='consumed', consumed_at=clock_timestamp() WHERE id=$1`, enrolling.challengeID)
			return err
		})
	}()
	drainedEnrol := false
	defer func() {
		pauseEnrol.open()
		if !drainedEnrol {
			if err := <-enrolDone; err != nil {
				t.Logf("cleanup concurrent enrolment: %v", err)
			}
		}
	}()

	select {
	case <-pauseEnrol.reached:
	case err := <-enrolDone:
		drainedEnrol = true
		t.Fatalf("enrolment finished without taking LockPolicyStateShared: err=%v", err)
	case <-ctx.Done():
		t.Fatalf("enrolment did not reach LockPolicyStateShared: %v", ctx.Err())
	}

	changeDone := make(chan error, 1)
	go func() {
		changeDone <- service.ChangeSigningKey(ctx, owner.actor(), 1, nil)
	}()
	drainedChange := false
	defer func() {
		pauseEnrol.open()
		if !drainedChange {
			if err := <-changeDone; err != nil {
				t.Logf("cleanup key rotation: %v", err)
			}
		}
	}()

	waitPolicyLockWaiters(ctx, t, harness, 1, func() string {
		select {
		case err := <-changeDone:
			drainedChange = true
			if err != nil {
				return "ChangeSigningKey() returned early with error while enrolment held shared policy_state: " + err.Error()
			}
			return "ChangeSigningKey() committed while a concurrent enrolment held shared policy_state"
		default:
			return ""
		}
	})

	pauseEnrol.open()
	enrolErr := <-enrolDone
	drainedEnrol = true
	if enrolErr != nil {
		t.Fatalf("concurrent enrolment failed: %v", enrolErr)
	}
	changeErr := <-changeDone
	drainedChange = true
	if changeErr != nil {
		t.Fatalf("ChangeSigningKey() failed: %v", changeErr)
	}

	// An enrolment after rotation must observe epoch 2.
	seedPolicyEnrollment(ctx, t, harness, owner.userID)

	after, err := service.SigningKeys(ctx, owner.actor())
	if err != nil || len(after.Keys) != 2 ||
		after.Keys[0].Epoch != 2 || after.Keys[0].State != signingRootActive || after.Keys[0].Macs != 1 ||
		after.Keys[1].Epoch != 1 || after.Keys[1].State != signingRootRetiring || after.Keys[1].Macs != 2 {
		t.Fatalf("signing keys after concurrent enrolment and rotation = %+v, err=%v; want epoch 2 active (1 Mac) and epoch 1 retiring (2 Macs)", after, err)
	}
	if got := signingKeyAudit(ctx, t, harness, "policy.signing-key.changed")["devicesLeft"]; got != 2.0 {
		t.Fatalf("key-change audit devicesLeft = %v, want 2", got)
	}
}
