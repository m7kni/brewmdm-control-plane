package policy

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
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
