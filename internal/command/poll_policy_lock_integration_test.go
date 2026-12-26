package command

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// holdPolicy begins a policy change and leaves it open: it holds the lock that
// every activation takes first.
func holdPolicy(ctx context.Context, t *testing.T, f *ceilingFixture) pgx.Tx {
	t.Helper()
	change, err := f.harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = change.Rollback(context.Background()) })
	if _, err := change.Exec(ctx, `SELECT FROM policy_state WHERE singleton FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	return change
}

// Most polls find nothing to do. Those must not queue behind a policy change,
// or behind each other for the lock that a change takes.
func TestPollWithNothingWaitingDoesNotWaitForAPolicyChange(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	f := newCeilingFixture(ctx, t)
	device := f.binding(ctx, t)
	idle := func(when string) {
		t.Helper()
		change := holdPolicy(ctx, t, f)
		defer func() { _ = change.Rollback(ctx) }()
		pollCtx, done := context.WithTimeout(ctx, 5*time.Second)
		defer done()
		if _, err := f.service.NextOffer(pollCtx, device); !errors.Is(err, ErrNotFound) {
			t.Fatalf("poll %s during a policy change = %v, want %v at once", when, err, ErrNotFound)
		}
	}
	idle("with no work")
	created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(ctx, t, `UPDATE operation_targets SET next_eligible_at=clock_timestamp()+interval '1 hour' WHERE operation_id=$1`, created.Request.OperationID)
	idle("with work for later")
}

// pauseAfter holds the first statement that contains its text, once it has its
// answer.
type pauseAfter struct {
	text            string
	once            sync.Once
	reached, resume chan struct{}
}

type pauseAfterKey struct{}

func (p *pauseAfter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, pauseAfterKey{}, strings.Contains(data.SQL, p.text))
}

func (p *pauseAfter) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil || ctx.Value(pauseAfterKey{}) != true {
		return
	}
	p.once.Do(func() {
		close(p.reached)
		select {
		case <-p.resume:
		case <-ctx.Done():
		}
	})
}

// Work is queued just after a poll found none, and the policy it was queued
// under is then replaced. That poll holds no policy, so it must offer nothing.
// The next one finds the work, waits for the new policy, and obeys it.
func TestWorkQueuedDuringAPollIsLeftForTheNextOne(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, maximum string
		held          bool
	}{
		{"new policy allows it", "8.5", false},
		{"new policy forbids it", "8.4", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			f := newCeilingFixture(ctx, t)
			device := f.binding(ctx, t)
			pause := &pauseAfter{text: "SELECT EXISTS (SELECT 1 FROM operation_targets", reached: make(chan struct{}), resume: make(chan struct{})}
			config := f.harness.ApplicationPool().Config()
			config.ConnConfig.Tracer = pause
			paused, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(paused.Close)
			type answer struct {
				operation string
				err       error
			}
			poll := func(service *Store) <-chan answer {
				result := make(chan answer, 1)
				go func() {
					offer, err := service.NextOffer(ctx, device)
					result <- answer{offer.OperationID, err}
				}()
				return result
			}

			first := poll(NewStore(paused))
			select {
			case <-pause.reached:
			case got := <-first:
				t.Fatalf("poll ended before it looked for work: %+v", got)
			}
			created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
			if err != nil {
				t.Fatal(err)
			}
			operation := created.Request.OperationID
			change := holdPolicy(ctx, t, f)
			close(pause.resume)
			if got := <-first; !errors.Is(got.err, ErrNotFound) {
				t.Fatalf("poll that found no work = %+v, want %v", got, ErrNotFound)
			}
			var attempts int
			if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operation_delivery_attempts WHERE operation_id=$1`, operation).Scan(&attempts); err != nil {
				t.Fatal(err)
			}
			if value, _ := f.target(ctx, t, operation); value != "queued" || attempts != 0 {
				t.Fatalf("work after that poll = %s with %d attempts, want it untouched", value, attempts)
			}

			next := poll(f.service)
			waitForEndpointLockWaiters(ctx, t, f.harness.AdminPool(), "%policy_state%", 1, func() string {
				select {
				case got := <-next:
					return fmt.Sprintf("the next poll did not wait for the policy change: %+v", got)
				default:
					return ""
				}
			})
			revision := f.policyRevision + 1
			for _, statement := range []struct {
				text      string
				arguments []any
			}{
				{`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
					VALUES($1,$2,$3,clock_timestamp(),1,'policy',$4)`, []any{uuid.New(), revision, f.ownerID, digestBytes("replacement")}},
				{`INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES($1,'formula',$2,$3)`, []any{revision, ceilingCurl, test.maximum}},
				{`UPDATE policy_state SET current_baseline_revision=$1 WHERE singleton`, []any{revision}},
			} {
				if _, err := change.Exec(ctx, statement.text, statement.arguments...); err != nil {
					t.Fatal(err)
				}
			}
			if err := change.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			got := <-next
			value, disposition := f.target(ctx, t, operation)
			if test.held {
				if !errors.Is(got.err, ErrNotFound) || value != "failed" || disposition != "policy-changed" {
					t.Fatalf("next poll = %+v, work %s/%s; want no offer and failed/policy-changed", got, value, disposition)
				}
			} else if got.err != nil || got.operation != operation || value != "offered" {
				t.Fatalf("next poll = %+v, work %s; want an offer of %s", got, value, operation)
			}
		})
	}
}

// Regression for #126: two different devices polling for work (NextOffer) or
// starting work (Start) must not queue behind each other on policy_state, while
// an exclusive policy writer (holdPolicy) must still block them.
func TestConcurrentPollsAndStartsDoNotQueueBehindPolicyLock(t *testing.T) {
	t.Parallel()

	setupTwoDevices := func(ctx context.Context, t *testing.T, tag string) (*ceilingFixture, DeviceBinding, DeviceBinding, CreateResult) {
		t.Helper()
		f := newCeilingFixture(ctx, t)
		epB := seedOperationEndpoint(ctx, t, f.harness, f.ownerID)
		seedOperationEffectivePolicy(ctx, t, f.harness, epB.endpointID, f.policyRevision)
		deviceA := f.binding(ctx, t)
		deviceB := DeviceBinding{
			EndpointID: epB.endpointID,
			KeyID:      epB.keyID,
			SessionID:  seedOperationDeviceSession(ctx, t, f.harness, epB),
		}
		created, err := f.service.Create(ctx, operationCreateInput(f.ownerID, f.sessionID, []string{f.endpoint.endpointID, epB.endpointID}, tag))
		if err != nil {
			t.Fatal(err)
		}
		return f, deviceA, deviceB, created
	}

	t.Run("polls", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		f, deviceA, deviceB, created := setupTwoDevices(ctx, t, "concurrent-polls")

		pause := &pauseAfter{text: "FROM policy_state", reached: make(chan struct{}), resume: make(chan struct{})}
		config := f.harness.ApplicationPool().Config().Copy()
		config.ConnConfig.Tracer = pause
		pausedPool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pausedPool.Close)

		type pollOutcome struct {
			offer protocol.OperationOfferV1
			err   error
		}
		doneA := make(chan pollOutcome, 1)
		go func() {
			offer, err := NewStore(pausedPool).NextOffer(ctx, deviceA)
			doneA <- pollOutcome{offer: offer, err: err}
		}()
		var resumeOnce sync.Once
		resume := func() { resumeOnce.Do(func() { close(pause.resume) }) }
		drained := false
		defer func() {
			resume()
			if !drained {
				<-doneA
			}
		}()

		select {
		case <-pause.reached:
		case got := <-doneA:
			drained = true
			t.Fatalf("device A NextOffer() returned before holding policy_state lock: err=%v", got.err)
		case <-ctx.Done():
			t.Fatalf("device A NextOffer() did not reach policy_state lock: %v", ctx.Err())
		}

		pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
		defer pollCancel()
		offerB, err := f.service.NextOffer(pollCtx, deviceB)
		if err != nil {
			t.Fatalf("device B NextOffer() while device A holds policy_state lock = %v (ctx=%v), want completion within 5s", err, pollCtx.Err())
		}
		if offerB.OperationID != created.Request.OperationID {
			t.Fatalf("device B offer operation = %q, want %q", offerB.OperationID, created.Request.OperationID)
		}

		resume()
		gotA := <-doneA
		drained = true
		if gotA.err != nil || gotA.offer.OperationID != created.Request.OperationID {
			t.Fatalf("device A NextOffer() after release = %+v, err=%v; want operation %q", gotA.offer, gotA.err, created.Request.OperationID)
		}
	})

	t.Run("starts", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		f, deviceA, deviceB, _ := setupTwoDevices(ctx, t, "concurrent-starts")

		acknowledge := func(device DeviceBinding, tag string) (protocol.OperationOfferV1, string) {
			t.Helper()
			offer, err := f.service.NextOffer(ctx, device)
			if err != nil {
				t.Fatalf("NextOffer(%s): %v", tag, err)
			}
			journal := encodedDigest("concurrent-start-journal-" + tag)
			if _, err := f.service.Acknowledge(ctx, device, protocol.OperationAcknowledgementRequestV1{
				OperationBaseV1: protocol.OperationBaseV1{
					SchemaID:        protocol.OperationAcknowledgementRequestV1SchemaID,
					ProtocolVersion: protocol.OperationCommandProtocolVersion,
				},
				OperationID:       offer.OperationID,
				DeliveryAttemptID: offer.DeliveryAttemptID,
				OfferDigest:       offer.OfferDigest,
				JournalDigest:     journal,
				AcknowledgedAt:    testUnixNow(),
			}); err != nil {
				t.Fatalf("Acknowledge(%s): %v", tag, err)
			}
			return offer, journal
		}
		startRequest := func(offer protocol.OperationOfferV1, journal, tag string) protocol.OperationStartRequestV1 {
			return protocol.OperationStartRequestV1{
				OperationBaseV1: protocol.OperationBaseV1{
					SchemaID:        protocol.OperationStartRequestV1SchemaID,
					ProtocolVersion: protocol.OperationCommandProtocolVersion,
				},
				OperationID:       offer.OperationID,
				DeliveryAttemptID: offer.DeliveryAttemptID,
				OfferDigest:       offer.OfferDigest,
				JournalDigest:     journal,
				PolicyIdentity:    offer.PolicyIdentity,
				PreStateDigest:    encodedDigest("concurrent-start-pre-" + tag),
				RequestedAt:       testUnixNow(),
			}
		}

		offerA, journalA := acknowledge(deviceA, "a")
		offerB, journalB := acknowledge(deviceB, "b")
		reqA := startRequest(offerA, journalA, "a")
		reqB := startRequest(offerB, journalB, "b")

		pause := &pauseAfter{text: "FROM policy_state", reached: make(chan struct{}), resume: make(chan struct{})}
		config := f.harness.ApplicationPool().Config().Copy()
		config.ConnConfig.Tracer = pause
		pausedPool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pausedPool.Close)

		type startOutcome struct {
			receipt protocol.OperationStartReceiptV1
			err     error
		}
		doneA := make(chan startOutcome, 1)
		go func() {
			receipt, err := NewStore(pausedPool).Start(ctx, deviceA, reqA)
			doneA <- startOutcome{receipt: receipt, err: err}
		}()
		var resumeOnce sync.Once
		resume := func() { resumeOnce.Do(func() { close(pause.resume) }) }
		drained := false
		defer func() {
			resume()
			if !drained {
				<-doneA
			}
		}()

		select {
		case <-pause.reached:
		case got := <-doneA:
			drained = true
			t.Fatalf("device A Start() returned before holding policy_state lock: err=%v", got.err)
		case <-ctx.Done():
			t.Fatalf("device A Start() did not reach policy_state lock: %v", ctx.Err())
		}

		startCtx, startCancel := context.WithTimeout(ctx, 5*time.Second)
		defer startCancel()
		receiptB, err := f.service.Start(startCtx, deviceB, reqB)
		if err != nil {
			t.Fatalf("device B Start() while device A holds policy_state lock = %v (ctx=%v), want completion within 5s", err, startCtx.Err())
		}
		if receiptB.State != "running" {
			t.Fatalf("device B Start() state = %q, want running", receiptB.State)
		}

		resume()
		gotA := <-doneA
		drained = true
		if gotA.err != nil || gotA.receipt.State != "running" {
			t.Fatalf("device A Start() after release = %+v, err=%v; want running", gotA.receipt, gotA.err)
		}

		// Start must still serialize against an exclusive policy writer so a
		// dropped lock cannot falsely satisfy the concurrency check above.
		if _, err := f.service.Create(ctx, operationCreateInput(f.ownerID, f.sessionID, []string{f.endpoint.endpointID}, "start-waits-for-writer")); err != nil {
			t.Fatal(err)
		}
		offerW, journalW := acknowledge(deviceA, "writer")
		reqW := startRequest(offerW, journalW, "writer")
		change := holdPolicy(ctx, t, f)
		blocked := make(chan startOutcome, 1)
		go func() {
			receipt, err := f.service.Start(ctx, deviceA, reqW)
			blocked <- startOutcome{receipt: receipt, err: err}
		}()
		waitForEndpointLockWaiters(ctx, t, f.harness.AdminPool(), "%policy_state%", 1, func() string {
			select {
			case got := <-blocked:
				return fmt.Sprintf("Start() did not wait for exclusive policy writer: %+v", got)
			default:
				return ""
			}
		})
		if err := change.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		gotW := <-blocked
		if gotW.err != nil || gotW.receipt.State != "running" {
			t.Fatalf("Start() after writer release = %+v, err=%v; want running", gotW.receipt, gotW.err)
		}
	})
}

// Losing a required capability is decisive even when endpoint coverage is
// temporarily unreadable. A request that still needs a coverage decision must
// stay pending, not be handed out or closed with its neighbour.
func TestNextOfferLegacyTapLossPrecedesEndpointLookup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	device := f.binding(ctx, t)
	legacy, err := f.create(ctx, ceilingInstall, "formula", "owner/tools/widget")
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := f.create(ctx, ceilingInstall, "formula", "homebrew/core/sl")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(ctx, t, `UPDATE operation_targets SET requires_software_manage=NULL WHERE operation_id=$1`, legacy.Request.OperationID)
	f.exec(ctx, t, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.ownerID)
	func() {
		f.exec(ctx, t, `REVOKE EXECUTE ON FUNCTION public.access_endpoint(uuid,uuid[],boolean,uuid[],uuid) FROM brewmdm_app`)
		defer f.exec(ctx, t, `GRANT EXECUTE ON FUNCTION public.access_endpoint(uuid,uuid[],boolean,uuid[],uuid) TO brewmdm_app`)
		if _, err := f.service.NextOffer(ctx, device); !errors.Is(err, ErrNotFound) {
			t.Fatalf("poll without coverage = %v, want no offer", err)
		}
	}()
	if state, reason := f.target(ctx, t, legacy.Request.OperationID); state != "target-authority-revoked" || reason != "requester-ended" {
		t.Fatalf("legacy target = %q/%q, want target-authority-revoked/requester-ended", state, reason)
	}
	if state, reason := f.target(ctx, t, ordinary.Request.OperationID); state != "queued" || reason != "" {
		t.Fatalf("ordinary target = %q/%q, want pending", state, reason)
	}
	if offer, err := f.service.NextOffer(ctx, device); err != nil || offer.OperationID != ordinary.Request.OperationID {
		t.Fatalf("poll after recovery = %q, %v, want ordinary operation", offer.OperationID, err)
	}
}

// Regression for #126 (hazard 1): NextOffer holds policy_state in shared mode
// before evaluating a legacy target whose requires_software_manage is NULL.
// Calling exclusive InstallAddsTap would attempt to upgrade FOR SHARE to FOR
// UPDATE in the same transaction, blocking against any concurrent shared reader
// (or deadlocking 40P01 with a second upgrader). InstallAddsTapShared keeps the
// entire NextOffer transaction in shared mode.
func TestNextOfferLegacyTapAuthorityStaysShared(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	f := newCeilingFixture(ctx, t)
	device := f.binding(ctx, t)
	created, err := f.create(ctx, ceilingInstall, "formula", "owner/tools/widget")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(ctx, t, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.ownerID)
	f.exec(ctx, t, `UPDATE operation_targets SET requires_software_manage=NULL WHERE operation_id=$1`, created.Request.OperationID)

	sharedTx, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sharedTx.Rollback(context.Background()) })
	if _, err := policyservice.LockStateForShare(ctx, sharedTx); err != nil {
		t.Fatal(err)
	}

	pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
	defer pollCancel()
	if _, err := f.service.NextOffer(pollCtx, device); !errors.Is(err, ErrNotFound) || pollCtx.Err() != nil {
		t.Fatalf("NextOffer() on legacy tap target with concurrent shared policy reader = %v (ctx=%v), want %v within 5s", err, pollCtx.Err(), ErrNotFound)
	}
	state, disposition := f.target(ctx, t, created.Request.OperationID)
	if state != "target-authority-revoked" || disposition != "requester-ended" {
		t.Fatalf("legacy target state=%q disposition=%q, want target-authority-revoked/requester-ended", state, disposition)
	}
}
