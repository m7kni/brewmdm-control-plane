package push

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	boundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/push"
	"github.com/micromdm/nanomdm/push/nanopush"
)

func TestDispatchTokenDeadEligibilityFence(t *testing.T) {
	t.Parallel()
	h, base, id := dispatchHarness(t)
	pool := h.ApplicationPool()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'dispatch-device',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	provider := observationProvider(func(_ context.Context, infos []*mdm.Push) (map[string]*push.Response, error) {
		calls++
		if len(infos) != 1 {
			t.Fatalf("provider targets=%d", len(infos))
		}
		rejection := fmt.Errorf("push HTTP status: 410: %w", &nanopush.JSONPushError{Reason: "Unregistered"})
		return map[string]*push.Response{infos[0].Token.String(): {Err: rejection}}, nil
	})
	d, err := newPostgresDispatcher(pool, base.recorder, &countingCredentials{}, provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.providers.close)
	dispatchEnqueue(t, h, id, "token-dead-fence")
	run := func(wantCalls int, disabled bool) {
		t.Helper()
		dispatchDue(t, h)
		if worked, err := d.RunNext(ctx); err != nil || !worked || calls != wantCalls {
			t.Fatalf("dispatch worked=%v calls=%d: %v", worked, calls, err)
		}
		var enabled, observed bool
		if err := pool.QueryRow(ctx, `SELECT enabled,EXISTS(SELECT 1 FROM mdm_push_observations WHERE enrolment_id=$1 AND reason_class='token_dead') FROM mdm_enrolments WHERE id=$1`, id).Scan(&enabled, &observed); err != nil || enabled == disabled || observed != disabled {
			t.Fatalf("enabled=%v observation=%v: %v", enabled, observed, err)
		}
		count := 0
		if disabled {
			count = 1
		}
		assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", id, count)
	}
	for i, lock := range []string{"endpoint", "channel"} {
		holder, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.Rollback(context.Background()) }()
		if lock == "endpoint" {
			_, err = holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint)
		} else {
			err = boundary.LockDeviceChannel(ctx, holder, "dispatch-device")
		}
		if err != nil {
			t.Fatal(err)
		}
		run(i+1, false)
		if err := holder.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run(3, true)
}

func TestFinalRewakeRetriesTokenDeadPersistence(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	f.sweep(due)
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'slow-wake-device',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_push_dispatch SET attempts=$2 WHERE enrolment_id=$1 AND rewake`, f.id, dispatchAttemptCap-1); err != nil {
		t.Fatal(err)
	}
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if err := boundary.LockDeviceChannel(ctx, holder, "slow-wake-device"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	f.d.send = func(ctx context.Context, claim dispatchClaim, r *PostgresOutcomeRecorder) (Outcome, error) {
		calls++
		if !claim.rewake || claim.attempt != dispatchAttemptCap {
			t.Fatal("expected final re-wake")
		}
		err := r.record(ctx, claim.enrolment, OutcomeTokenDead, true)
		if !errors.Is(err, boundary.ErrTargetMutationSetChanged) {
			t.Fatalf("expected fence contention: %v", err)
		}
		if releaseErr := holder.Commit(ctx); releaseErr != nil {
			t.Fatal(releaseErr)
		}
		return OutcomeTokenDead, errors.Join(&sendFailure{stage: "response", providerReply: true}, err)
	}
	dispatchDue(t, f.h)
	f.dispatch(true)
	var disabled, observed bool
	if err := pool.QueryRow(ctx, `SELECT NOT enabled,EXISTS(SELECT 1 FROM mdm_push_observations WHERE enrolment_id=$1 AND reason_class='token_dead') FROM mdm_enrolments WHERE id=$1`, f.id).Scan(&disabled, &observed); err != nil || !disabled || !observed || calls != 1 {
		t.Fatalf("disabled=%v observed=%v sends=%d: %v", disabled, observed, calls, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", f.id, 1)
}

// deferFinalTokenDead holds the eligibility lock past every immediate retry
// on the final re-wake, then releases it and lets the deferral fall due.
func deferFinalTokenDead(t *testing.T) (f *rewakeFixture, calls *int, exhausted error) {
	t.Helper()
	f, calls, exhausted = deferFinalTokenDeadAsWritten(t)
	// Let any lease lapse and make the wake due, as time would.
	if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch SET due_at=clock_timestamp()-interval '1 second',lease_until=CASE WHEN lease_id IS NULL THEN NULL ELSE clock_timestamp()-interval '1 second' END WHERE enrolment_id=$1`, f.id); err != nil {
		t.Fatal(err)
	}
	return f, calls, exhausted
}

// deferFinalTokenDeadAsWritten leaves the deferred row exactly as the
// dispatcher wrote it, with the eligibility lock released.
func deferFinalTokenDeadAsWritten(t *testing.T) (f *rewakeFixture, calls *int, exhausted error) {
	t.Helper()
	f = newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	f.sweep(due)
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	endpoint, owner := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'slow-wake-device',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_push_dispatch SET attempts=$2 WHERE enrolment_id=$1 AND rewake`, f.id, dispatchAttemptCap-1); err != nil {
		t.Fatal(err)
	}
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if err := boundary.LockDeviceChannel(ctx, holder, "slow-wake-device"); err != nil {
		t.Fatal(err)
	}
	calls = new(int)
	f.d.send = func(ctx context.Context, claim dispatchClaim, r *PostgresOutcomeRecorder) (Outcome, error) {
		*calls++
		if !claim.rewake || claim.attempt != dispatchAttemptCap {
			t.Fatal("expected final re-wake")
		}
		err := r.record(ctx, claim.enrolment, OutcomeTokenDead, true)
		if !errors.Is(err, boundary.ErrTargetMutationSetChanged) {
			t.Fatalf("expected fence contention: %v", err)
		}
		return OutcomeTokenDead, errors.Join(&sendFailure{stage: "response", providerReply: true}, err)
	}
	dispatchDue(t, f.h)
	_, exhausted = f.d.RunNext(ctx)
	var enabled bool
	if err := pool.QueryRow(ctx, `SELECT enabled FROM mdm_enrolments WHERE id=$1`, f.id).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("enrolment disabled under the held lock: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", f.id, 0)
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return f, calls, exhausted
}

// The confirmed reply must survive the capped claim: a later claim, after the
// lease would have expired, records it without contacting APNs again.
func TestFinalRewakeKeepsTokenDeadAfterRetryBudget(t *testing.T) {
	t.Parallel()
	f, calls, exhausted := deferFinalTokenDead(t)
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	if worked, err := f.d.RunNext(ctx); err != nil || !worked {
		t.Fatalf("resumed claim worked=%v: %v", worked, err)
	}
	var disabled, observed bool
	if err := pool.QueryRow(ctx, `SELECT NOT enabled,EXISTS(SELECT 1 FROM mdm_push_observations WHERE enrolment_id=$1 AND reason_class='token_dead') FROM mdm_enrolments WHERE id=$1`, f.id).Scan(&disabled, &observed); err != nil || !disabled || !observed || *calls != 1 {
		t.Fatalf("confirmed dead token lost after retry budget: disabled=%v observed=%v sends=%d first run: %v, %v", disabled, observed, *calls, exhausted, err)
	}
	if exhausted != nil {
		t.Fatalf("exhausted retry stopped the worker: %v", exhausted)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", f.id, 1)
	f.dispatch(true)
	f.assertWakes(0)
	f.assertNoCampaign()
}

// A TokenUpdate can stamp last_seen_at before the deferral and commit after
// it. The deferred record covers only the rejected token: the resumed claim
// must drop the campaign and leave the replacement token enabled.
func TestDeferredTokenDeadIgnoresLaterTokenUpdate(t *testing.T) {
	t.Parallel()
	f, calls, _ := deferFinalTokenDead(t)
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	// With no live command left, the TokenUpdate's wake trigger leaves the
	// capped re-wake row in place.
	f.setExpiry("lost-reply", time.Now().Add(-time.Minute))
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET token_hex='feedface',token_update_tally=token_update_tally+1 WHERE id=$1`, f.id); err != nil {
		t.Fatal(err)
	}
	if worked, err := f.d.RunNext(ctx); err != nil || !worked {
		t.Fatalf("resumed claim worked=%v: %v", worked, err)
	}
	var enabled bool
	var token string
	if err := pool.QueryRow(ctx, `SELECT enabled,COALESCE(token_hex,'') FROM mdm_enrolments WHERE id=$1`, f.id).Scan(&enabled, &token); err != nil || !enabled || token != "feedface" || *calls != 1 {
		t.Fatalf("replacement token disabled by an older reply: enabled=%v token=%q sends=%d: %v", enabled, token, *calls, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", f.id, 0)
	f.assertWakes(0)
	f.assertNoCampaign()
}

// New work for a replacement token must not wait behind the deferral marker.
func TestDeferredTokenDeadDoesNotDelayNewWake(t *testing.T) {
	t.Parallel()
	f, _, _ := deferFinalTokenDeadAsWritten(t)
	ctx := t.Context()
	f.setExpiry("lost-reply", time.Now().Add(time.Hour))
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET token_hex='feedface',token_update_tally=token_update_tally+1 WHERE id=$1`, f.id); err != nil {
		t.Fatal(err)
	}
	dispatchDue(t, f.h)
	sends := 0
	f.d.send = func(_ context.Context, claim dispatchClaim, _ *PostgresOutcomeRecorder) (Outcome, error) {
		sends++
		if claim.rewake || claim.enrolment.TokenHex != "feedface" {
			t.Errorf("claim rewake=%v token=%q, want a fresh wake for the replacement token", claim.rewake, claim.enrolment.TokenHex)
		}
		return OutcomeDelivered, nil
	}
	if worked, err := f.d.RunNext(ctx); err != nil || !worked || sends != 1 {
		t.Fatalf("fresh wake held behind the deferral marker: worked=%v sends=%d: %v", worked, sends, err)
	}
}

// A resume that is interrupted before it records the reply must leave the
// deferred intent for the next claim, still without contacting APNs.
func TestInterruptedTokenDeadResumeStaysRecoverable(t *testing.T) {
	t.Parallel()
	f, calls, _ := deferFinalTokenDead(t)
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	claim, worked, err := f.d.claim(ctx)
	if err != nil || !worked || claim == nil || !claim.recordDead {
		t.Fatalf("resume claim=%+v worked=%v: %v", claim, worked, err)
	}
	// The process stops here. Its lease lapses as time would.
	if _, err := pool.Exec(ctx, `UPDATE mdm_push_dispatch SET lease_until=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, f.id); err != nil {
		t.Fatal(err)
	}
	if worked, err := f.d.RunNext(ctx); err != nil || !worked {
		t.Fatalf("second resume worked=%v: %v", worked, err)
	}
	var disabled bool
	if err := pool.QueryRow(ctx, `SELECT NOT enabled FROM mdm_enrolments WHERE id=$1`, f.id).Scan(&disabled); err != nil || !disabled || *calls != 1 {
		t.Fatalf("interrupted resume lost the dead token: disabled=%v sends=%d: %v", disabled, *calls, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", f.id, 1)
}
