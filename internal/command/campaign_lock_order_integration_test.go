package command

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type commandLockOrderBarrier struct {
	match     func(string) bool
	nth       int32
	hits      atomic.Int32
	once      sync.Once
	reached   chan struct{}
	release   chan struct{}
	released  sync.Once
	deadlocks atomic.Int32
}

type commandLockOrderKey struct{}

func newCommandLockOrderBarrier(match func(string) bool, nth int32) *commandLockOrderBarrier {
	if nth < 1 {
		nth = 1
	}
	return &commandLockOrderBarrier{match: match, nth: nth, reached: make(chan struct{}), release: make(chan struct{})}
}

func (b *commandLockOrderBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if b.match(data.SQL) {
		return context.WithValue(ctx, commandLockOrderKey{}, true)
	}
	return ctx
}

func (b *commandLockOrderBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40P01" {
		b.deadlocks.Add(1)
	}
	if data.Err == nil && ctx.Value(commandLockOrderKey{}) == true {
		if b.hits.Add(1) == b.nth {
			b.once.Do(func() {
				close(b.reached)
				select {
				case <-b.release:
				case <-ctx.Done():
				}
			})
		}
	}
}

func (b *commandLockOrderBarrier) open() { b.released.Do(func() { close(b.release) }) }

func commandLockOrderPool(ctx context.Context, t *testing.T, harness *testdb.Harness, barrier *commandLockOrderBarrier) *pgxpool.Pool {
	t.Helper()
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

type commandLockOrderOutcome struct{ held, waiter error }

func raceCommandLockOrder(ctx context.Context, t *testing.T, harness *testdb.Harness, barrier *commandLockOrderBarrier, held, waiter func(context.Context) error) commandLockOrderOutcome {
	t.Helper()
	defer barrier.open()
	heldResult, waiterResult := make(chan error, 1), make(chan error, 1)
	go func() { heldResult <- held(ctx) }()
	select {
	case <-barrier.reached:
	case err := <-heldResult:
		t.Fatalf("held transaction ended before its barrier: %v", err)
	case <-ctx.Done():
		t.Fatal("barrier not reached: ", ctx.Err())
	}
	go func() { waiterResult <- waiter(ctx) }()
	for {
		var waiting int
		if err := harness.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-waiterResult:
			t.Fatalf("waiting transaction ended without meeting the held locks: %v", err)
		case <-ctx.Done():
			t.Fatal("no lock wait: ", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	barrier.open()
	receive := func(results chan error) error {
		select {
		case err := <-results:
			return err
		case <-ctx.Done():
			t.Fatal("racer did not finish: ", ctx.Err())
			return nil
		}
	}
	return commandLockOrderOutcome{held: receive(heldResult), waiter: receive(waiterResult)}
}

func seedCampaignForOperation(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, operationID, commandKind, packageIdentity string, endpointIDs []string) uuid.UUID {
	t.Helper()
	campaignID := uuid.New()
	pool := harness.MigrationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO operation_campaigns(
		id,creator_user_id,command_kind,package_kind,package_identity,
		target_snapshot_digest,target_snapshot_json,state,current_stage,stage_count,
		automatic_halt_failure_ratio_basis_points,staged_ratio_basis_points_denominator,
		created_at,updated_at
	) VALUES($1,$2,$3,'formula',$4,$5,$6,'active',1,1,9000,10000,now(),now())`,
		campaignID, ownerID, commandKind, packageIdentity, digestBytes("campaign-snapshot-"+campaignID.String()), []byte(`{"targets":[]}`)); err != nil {
		t.Fatalf("insert operation_campaigns: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO operation_campaign_stages(
		campaign_id,stage_number,cumulative_basis_points,start_target_ordinal,end_target_ordinal,promoted_at
	) VALUES($1,1,10000,0,$2,now())`, campaignID, len(endpointIDs)); err != nil {
		t.Fatalf("insert operation_campaign_stages: %v", err)
	}
	for ordinal, endpointID := range endpointIDs {
		if _, err := pool.Exec(ctx, `INSERT INTO operation_campaign_targets(campaign_id,endpoint_id,target_ordinal,stage_number)
			VALUES($1,$2,$3,1)`, campaignID, endpointID, ordinal); err != nil {
			t.Fatalf("insert operation_campaign_targets: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO operation_campaign_children(campaign_id,stage_number,batch_number,operation_id,created_at)
		VALUES($1,1,1,$2,now())`, campaignID, operationID); err != nil {
		t.Fatalf("insert operation_campaign_children: %v", err)
	}
	return campaignID
}

// Regression for #126 (hazard 4): ending a campaign target in NextOffer locks
// its owning campaign row via trigger (or explicitly before version-ceiling
// checks). NextOffer must commit and release that campaign lock before polling
// a second campaign, or two devices polling two campaigns in opposite orders
// deadlock (40P01).
func TestNextOfferReleasesCampaignLockBeforeSecondCampaign(t *testing.T) {
	t.Parallel()

	t.Run("expired campaign target", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		harness := startOperationSchema(t)
		ownerID, sessionID := seedOperationOwner(ctx, t, harness)
		device := seedOperationEndpoint(ctx, t, harness, ownerID)
		seedOperationEffectivePolicy(ctx, t, harness, device.endpointID, 1)
		binding := DeviceBinding{EndpointID: device.endpointID, KeyID: device.keyID, SessionID: seedOperationDeviceSession(ctx, t, harness, device)}

		service := NewStore(harness.ApplicationPool())
		first, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{device.endpointID}, "campaign-release-expired-first"))
		if err != nil {
			t.Fatal(err)
		}
		second, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{device.endpointID}, "campaign-release-expired-second"))
		if err != nil {
			t.Fatal(err)
		}
		firstCampaign := seedCampaignForOperation(ctx, t, harness, ownerID, first.Request.OperationID, "homebrew-install", "homebrew/core/sl", []string{device.endpointID})
		_ = seedCampaignForOperation(ctx, t, harness, ownerID, second.Request.OperationID, "homebrew-install", "homebrew/core/sl", []string{device.endpointID})

		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operations SET created_at=clock_timestamp()-interval '2 minutes',expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, first.Request.OperationID); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '2 minutes' WHERE operation_id=$1 AND endpoint_id=$2`, first.Request.OperationID, device.endpointID); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '1 minute' WHERE operation_id=$1 AND endpoint_id=$2`, second.Request.OperationID, device.endpointID); err != nil {
			t.Fatal(err)
		}

		// Pause once NextOffer locks the second campaign's row. The first
		// campaign expired before reaching this query, so this is hit 1.
		barrier := newCommandLockOrderBarrier(func(query string) bool {
			return strings.Contains(query, "FROM operation_campaigns") && strings.Contains(query, "FOR UPDATE")
		}, 1)
		defer barrier.open()
		pool := commandLockOrderPool(ctx, t, harness, barrier)
		type pollResult struct {
			offer protocol.OperationOfferV1
			err   error
		}
		done := make(chan pollResult, 1)
		go func() {
			offer, err := NewStore(pool).NextOffer(ctx, binding)
			done <- pollResult{offer: offer, err: err}
		}()
		select {
		case <-barrier.reached:
		case got := <-done:
			t.Fatalf("NextOffer ended before locking the second campaign: %+v", got)
		case <-ctx.Done():
			t.Fatal("barrier not reached: ", ctx.Err())
		}

		// The first campaign must already be unlocked because its target's
		// terminal update committed in its own transaction.
		var firstStillLocked bool
		if _, err := harness.AdminPool().Exec(ctx, `SELECT 1 FROM operation_campaigns WHERE id=$1 FOR UPDATE NOWAIT`, firstCampaign); err != nil {
			firstStillLocked = true
		}
		barrier.open()
		got := <-done
		if firstStillLocked {
			t.Fatal("NextOffer still held the first campaign row lock while locking the second campaign")
		}
		if got.err != nil || got.offer.OperationID != second.Request.OperationID {
			t.Fatalf("NextOffer offer=%s err=%v, want offer for %s", got.offer.OperationID, got.err, second.Request.OperationID)
		}
		var firstState string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, first.Request.OperationID, device.endpointID).Scan(&firstState); err != nil || firstState != "expired" {
			t.Fatalf("first target state=%q error=%v, want expired", firstState, err)
		}
	})

	t.Run("version-ceiling-held campaign target", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		f := newCeilingFixture(ctx, t)
		binding := f.binding(ctx, t)

		first, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
		if err != nil {
			t.Fatal(err)
		}
		// An uninstall is never held by version ceilings, while any outdated
		// capped formula holds back every install or upgrade.
		second, err := f.create(ctx, ceilingUninstall, "formula", "homebrew/core/wget")
		if err != nil {
			t.Fatal(err)
		}
		firstCampaign := seedCampaignForOperation(ctx, t, f.harness, f.ownerID, first.Request.OperationID, "homebrew-upgrade", ceilingCurl, []string{f.endpoint.endpointID})
		_ = seedCampaignForOperation(ctx, t, f.harness, f.ownerID, second.Request.OperationID, "homebrew-uninstall", "homebrew/core/wget", []string{f.endpoint.endpointID})

		f.exec(ctx, t, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '2 minutes' WHERE operation_id=$1 AND endpoint_id=$2`, first.Request.OperationID, f.endpoint.endpointID)
		f.exec(ctx, t, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-interval '1 minute' WHERE operation_id=$1 AND endpoint_id=$2`, second.Request.OperationID, f.endpoint.endpointID)
		// Activate a ceiling that holds curl back (8.5 > 8.4) while admitting the uninstall.
		f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.4"))

		// NextOffer locks campaign 1 before checking curl's ceiling (hit 1),
		// fails curl, and then locks campaign 2 (hit 2).
		barrier := newCommandLockOrderBarrier(func(query string) bool {
			return strings.Contains(query, "FROM operation_campaigns") && strings.Contains(query, "FOR UPDATE")
		}, 2)
		defer barrier.open()
		pool := commandLockOrderPool(ctx, t, f.harness, barrier)
		type pollResult struct {
			offer protocol.OperationOfferV1
			err   error
		}
		done := make(chan pollResult, 1)
		go func() {
			offer, err := NewStore(pool).NextOffer(ctx, binding)
			done <- pollResult{offer: offer, err: err}
		}()
		select {
		case <-barrier.reached:
		case got := <-done:
			t.Fatalf("NextOffer ended before locking the second campaign: %+v", got)
		case <-ctx.Done():
			t.Fatal("barrier not reached: ", ctx.Err())
		}

		var firstStillLocked bool
		if _, err := f.harness.AdminPool().Exec(ctx, `SELECT 1 FROM operation_campaigns WHERE id=$1 FOR UPDATE NOWAIT`, firstCampaign); err != nil {
			firstStillLocked = true
		}
		barrier.open()
		got := <-done
		if firstStillLocked {
			t.Fatal("NextOffer still held the first campaign row lock after failing its target on a version ceiling")
		}
		if got.err != nil || got.offer.OperationID != second.Request.OperationID {
			t.Fatalf("NextOffer offer=%s err=%v, want offer for %s", got.offer.OperationID, got.err, second.Request.OperationID)
		}
		state, disposition := f.target(ctx, t, first.Request.OperationID)
		if state != "failed" || disposition != "policy-changed" {
			t.Fatalf("first target = %s/%s, want failed/policy-changed", state, disposition)
		}
	})
}

// Regression for #126 (hazard 4): two devices polling two campaigns in opposite
// orders while ending campaign targets must never deadlock (40P01).
func TestNextOfferTwoDevicesTwoCampaignsNoDeadlock(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	harness := startOperationSchema(t)
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	devA := seedOperationEndpoint(ctx, t, harness, ownerID)
	devB := seedOperationEndpoint(ctx, t, harness, ownerID)
	keepOpen := seedOperationEndpoint(ctx, t, harness, ownerID)
	keepSucceeded := seedOperationEndpoint(ctx, t, harness, ownerID)
	for _, ep := range []operationEndpointFixture{devA, devB, keepOpen, keepSucceeded} {
		seedOperationEffectivePolicy(ctx, t, harness, ep.endpointID, 1)
	}
	bindingA := DeviceBinding{EndpointID: devA.endpointID, KeyID: devA.keyID, SessionID: seedOperationDeviceSession(ctx, t, harness, devA)}
	bindingB := DeviceBinding{EndpointID: devB.endpointID, KeyID: devB.keyID, SessionID: seedOperationDeviceSession(ctx, t, harness, devB)}

	targets := []string{devA.endpointID, devB.endpointID, keepOpen.endpointID, keepSucceeded.endpointID}
	service := NewStore(harness.ApplicationPool())
	op1, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, targets, "two-campaigns-op1"))
	if err != nil {
		t.Fatal(err)
	}
	op2, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, targets, "two-campaigns-op2"))
	if err != nil {
		t.Fatal(err)
	}
	// Mark keepSucceeded terminal before attaching the campaigns so both stay
	// active (below the 9000/10000 halt ratio) while devA and devB expire.
	for _, opID := range []string{op1.Request.OperationID, op2.Request.OperationID} {
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded' WHERE operation_id=$1 AND endpoint_id=$2`, opID, keepSucceeded.endpointID); err != nil {
			t.Fatal(err)
		}
	}
	_ = seedCampaignForOperation(ctx, t, harness, ownerID, op1.Request.OperationID, "homebrew-install", "homebrew/core/sl", targets)
	_ = seedCampaignForOperation(ctx, t, harness, ownerID, op2.Request.OperationID, "homebrew-install", "homebrew/core/sl", targets)

	if _, err := harness.AdminPool().Exec(ctx, `UPDATE operations SET created_at=clock_timestamp()-interval '2 minutes',expires_at=clock_timestamp()-interval '1 minute' WHERE id IN ($1,$2)`, op1.Request.OperationID, op2.Request.OperationID); err != nil {
		t.Fatal(err)
	}
	// devA visits op1 then op2; devB visits op2 then op1.
	for _, update := range []struct {
		opID, endpointID string
		minutesAgo       int
	}{
		{op1.Request.OperationID, devA.endpointID, 2},
		{op2.Request.OperationID, devA.endpointID, 1},
		{op2.Request.OperationID, devB.endpointID, 2},
		{op1.Request.OperationID, devB.endpointID, 1},
	} {
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()-make_interval(mins => $3) WHERE operation_id=$1 AND endpoint_id=$2`, update.opID, update.endpointID, update.minutesAgo); err != nil {
			t.Fatal(err)
		}
	}

	// Pause devA right after expiring its first campaign target (campaign 1 locked).
	barrier := newCommandLockOrderBarrier(func(query string) bool {
		return strings.HasPrefix(query, "UPDATE operation_targets SET state='expired'")
	}, 1)
	pool := commandLockOrderPool(ctx, t, harness, barrier)
	racingStore := NewStore(pool)
	outcome := raceCommandLockOrder(ctx, t, harness, barrier,
		func(ctx context.Context) error { _, err := racingStore.NextOffer(ctx, bindingA); return err },
		func(ctx context.Context) error { _, err := racingStore.NextOffer(ctx, bindingB); return err })
	if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
		t.Fatalf("two-device two-campaign NextOffer deadlocked (40P01 x%d): devA=%v devB=%v", deadlocks, outcome.held, outcome.waiter)
	}
	if !errors.Is(outcome.held, ErrNotFound) || !errors.Is(outcome.waiter, ErrNotFound) {
		t.Fatalf("devA=%v devB=%v, want ErrNotFound after expiring both campaign targets", outcome.held, outcome.waiter)
	}
	for _, check := range []struct{ opID, endpointID string }{
		{op1.Request.OperationID, devA.endpointID},
		{op2.Request.OperationID, devA.endpointID},
		{op1.Request.OperationID, devB.endpointID},
		{op2.Request.OperationID, devB.endpointID},
	} {
		var state string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, check.opID, check.endpointID).Scan(&state); err != nil || state != "expired" {
			t.Fatalf("target (%s, %s) state=%q err=%v, want expired", check.opID, check.endpointID, state, err)
		}
	}
}

// Regression for #126: NextOffer with work waiting and policy activation must
// agree on lock order (policy_state before managed_endpoints) in both
// interleavings with zero deadlocks.
func TestNextOfferAndPolicyActivationLockOrder(t *testing.T) {
	t.Parallel()
	for _, direction := range []string{"next-offer held then activation", "activation held then next-offer"} {
		t.Run(direction, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			harness := startOperationSchema(t)
			_, ownerID, ownerSessionID, ep, deviceSessionID, _ := seedLivePolicyEndpoint(ctx, t, harness)
			created, err := NewStore(harness.ApplicationPool()).Create(ctx, operationCreateInput(ownerID, ownerSessionID, []string{ep.endpointID}, "next-offer-activation-"+direction))
			if err != nil {
				t.Fatal(err)
			}
			binding := DeviceBinding{EndpointID: ep.endpointID, KeyID: ep.keyID, SessionID: deviceSessionID}

			open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
			input, err := policy.NewAuthoringInput(open, open)
			if err != nil {
				t.Fatal(err)
			}
			activation, err := policy.NewActivationRequest(ownerID, ownerSessionID, 1,
				endpoint.IdempotencyDigest(digestBytes("next-offer-activation-idem-"+direction)),
				endpoint.RequestFingerprint(digestBytes("next-offer-activation-fp-"+direction)), input)
			if err != nil {
				t.Fatal(err)
			}
			wrappingMaterial := sha256.Sum256([]byte("live policy wrapping material"))
			provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingMaterial[:])
			if err != nil {
				t.Fatal(err)
			}

			match := func(query string) bool {
				return strings.Contains(query, "FROM managed_endpoints WHERE id=$1 FOR UPDATE")
			}
			if direction == "activation held then next-offer" {
				match = func(query string) bool {
					return strings.Contains(query, "FROM policy_state") && strings.Contains(query, "FOR UPDATE")
				}
			}
			barrier := newCommandLockOrderBarrier(match, 1)
			pool := commandLockOrderPool(ctx, t, harness, barrier)
			tracedStore := NewStore(pool)
			tracedPolicy := policy.NewService(pool, provider, audit.NewPostgresAppender())

			var offer protocol.OperationOfferV1
			var receipt policy.ActivationReceipt
			runNextOffer := func(ctx context.Context) error {
				var err error
				offer, err = tracedStore.NextOffer(ctx, binding)
				return err
			}
			runActivate := func(ctx context.Context) error {
				var err error
				receipt, err = tracedPolicy.Activate(ctx, activation)
				return err
			}
			held, waiter := runNextOffer, runActivate
			if direction == "activation held then next-offer" {
				held, waiter = runActivate, runNextOffer
			}
			outcome := raceCommandLockOrder(ctx, t, harness, barrier, held, waiter)
			if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
				t.Fatalf("NextOffer vs Activate (%s) deadlocked (40P01 x%d): held=%v waiter=%v", direction, deadlocks, outcome.held, outcome.waiter)
			}
			if outcome.held != nil || outcome.waiter != nil {
				t.Fatalf("NextOffer vs Activate (%s): held=%v waiter=%v, want both to succeed", direction, outcome.held, outcome.waiter)
			}
			if offer.OperationID != created.Request.OperationID || receipt.Revision != 2 {
				t.Fatalf("offer=%s receipt.Revision=%d, want %s and 2", offer.OperationID, receipt.Revision, created.Request.OperationID)
			}
		})
	}
}
