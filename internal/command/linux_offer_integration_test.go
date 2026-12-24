package command

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/command/commandtest"
)

func TestLinuxFormulaBlockedBottleDoesNotHideNextOffer(t *testing.T) {
	for _, initial := range []string{"queued", "acknowledged"} {
		t.Run(initial, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			f := newCeilingFixture(ctx, t)
			binding := f.binding(ctx, t)
			commandtest.LinuxExecutor(t, f.harness, binding.EndpointID, binding.SessionID, ceilingCurl)
			first, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
			if err != nil {
				t.Fatal(err)
			}
			var original string
			var attempts int64
			if initial == "acknowledged" {
				offer, _ := f.acknowledged(ctx, t, binding)
				original, attempts = offer.OfferDigest, 1
			}
			next, err := f.create(ctx, ceilingUninstall, "formula", "homebrew/core/wget")
			if err != nil {
				t.Fatal(err)
			}
			f.exec(ctx, t, `UPDATE catalogue_availability_baseline_rows SET status='no-bottle',bottle_tag=NULL`)
			for range 2 {
				offer, err := f.service.NextOffer(ctx, binding)
				if err != nil || offer.OperationID != next.Request.OperationID {
					t.Fatalf("expected the following removal, got %q, %v", offer.OperationID, err)
				}
			}
			check := func(state, reason string, count int64) {
				t.Helper()
				view, err := f.service.Read(ctx, ReadInput{OwnerUserID: f.ownerID, SessionID: f.sessionID, OperationID: first.Request.OperationID, PageItems: operationReadTestPageItems})
				if err != nil || len(view.Targets) != 1 {
					t.Fatalf("owner read: %v", err)
				}
				block := view.Targets[0].OfferBlockReason
				if (reason == "") != (block == nil) || (block != nil && *block != reason) {
					t.Fatalf("owner read: want block %q, got %v", reason, block)
				}
				var got string
				var n int64
				err = f.harness.ApplicationPool().QueryRow(ctx, `SELECT coalesce(offer_block_reason,''),(SELECT count(*) FROM operation_delivery_attempts WHERE operation_id=$1) FROM operation_targets WHERE operation_id=$1`, first.Request.OperationID).Scan(&got, &n)
				if err != nil || got != reason || n != count {
					t.Fatalf("offer block %q, attempts %d: %v", got, n, err)
				}
				if s, terminal := f.target(ctx, t, first.Request.OperationID); s != state || terminal != "" {
					t.Fatalf("first target now %s/%s", s, terminal)
				}
			}
			check(initial, "missing-bottle", attempts)
			if _, err := f.service.Cancel(ctx, CancelInput{OwnerUserID: f.ownerID, SessionID: f.sessionID, OperationID: next.Request.OperationID, IdempotencyDigest: digestBytes("cancel-next"), RequestFingerprint: digestBytes("cancel-request")}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.service.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
				t.Fatalf("only blocked work: %v", err)
			}
			check(initial, "missing-bottle", attempts)
			f.exec(ctx, t, `UPDATE catalogue_availability_baseline_rows SET status='bottle',bottle_tag='arm64_linux'`)
			offer, err := f.service.NextOffer(ctx, binding)
			if err != nil || offer.OperationID != first.Request.OperationID {
				t.Fatalf("restored bottle: %v", err)
			}
			if original != "" && original != offer.OfferDigest {
				t.Fatal("replaced an acknowledged offer")
			}
			restored := "offered"
			if original != "" {
				restored = "acknowledged"
			}
			check(restored, "", 1)
		})
	}
}

// A removal behind a long queue of newly blocked upgrades must be offered
// on this poll. Count the database round trips, including authority checks
// and publication of the owner-visible reasons.
func TestLinuxOfferBlockedQueueCost(t *testing.T) {
	for _, n := range []int{50, 500, 5000} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			ctx := t.Context()
			f := newCeilingFixture(ctx, t)
			binding := f.binding(ctx, t)
			commandtest.LinuxExecutor(t, f.harness, binding.EndpointID, binding.SessionID, ceilingCurl)
			first, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
			if err != nil {
				t.Fatal(err)
			}
			f.exec(ctx, t, `WITH copies AS (
				INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,
					target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at)
				SELECT gen_random_uuid(),creator_kind,creator_user_id,command_kind,package_kind,package_identity,
					target_snapshot_digest,target_snapshot_json,sha256(convert_to(i::text,'UTF8')),request_json,protocol_version,created_at,expires_at
				FROM operations CROSS JOIN generate_series(2,$2::int) i WHERE id=$1
				RETURNING id
			)
			INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,
				policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at)
			SELECT copies.id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,
				policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at
			FROM operation_targets CROSS JOIN copies WHERE operation_id=$1`, first.Request.OperationID, n)
			next, err := f.create(ctx, ceilingUninstall, "formula", "homebrew/core/wget")
			if err != nil {
				t.Fatal(err)
			}
			f.exec(ctx, t, `UPDATE catalogue_availability_baseline_rows SET status='no-bottle',bottle_tag=NULL`)
			f.exec(ctx, t, `ANALYZE operation_targets, operations`)
			pool, counter := countingPool(ctx, t, f.harness)
			service := NewStore(pool)
			start := time.Now()
			offer, err := service.NextOffer(ctx, binding)
			elapsed, statements := time.Since(start), counter.count.Load()
			t.Logf("%d blocked: %s, %d statements", n, elapsed, statements)
			if err != nil || offer.OperationID != next.Request.OperationID {
				t.Fatalf("blocked upgrades hid the removal: %v", err)
			}
			if statements > 200 {
				t.Errorf("%d blocked targets took %d statements, want at most 200", n, statements)
			}
			var attempts, blocked int
			if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_delivery_attempts),
				count(*) FROM operation_targets WHERE offer_block_reason='missing-bottle' AND state='queued'`).Scan(&attempts, &blocked); err != nil {
				t.Fatal(err)
			}
			window, err := linuxOfferWindow()
			if err != nil {
				t.Fatal(err)
			}
			if attempts != 1 || blocked != int(window) || blocked == 0 || blocked == n {
				t.Errorf("%d attempts, marked %d of %d blocked upgrades, want one attempt and a bounded subset", attempts, blocked, n)
			}
		})
	}
}

func TestLinuxOfferRechecksBottleAfterPolicyWait(t *testing.T) {
	t.Parallel()
	f := newCeilingFixture(t.Context(), t)
	binding := f.binding(t.Context(), t)
	commandtest.LinuxExecutor(t, f.harness, binding.EndpointID, binding.SessionID, ceilingCurl)
	if _, err := f.create(t.Context(), ceilingUpgrade, "formula", ceilingCurl); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	change := holdPolicy(ctx, t, f)
	done := make(chan error, 1)
	go func() {
		_, err := f.service.NextOffer(ctx, binding)
		done <- err
	}()
	waitForEndpointLockWaiters(ctx, t, f.harness.AdminPool(), "%policy_state%", 1, func() string {
		select {
		case err := <-done:
			return fmt.Sprintf("poll returned before the policy lock (%v)", err)
		default:
			return ""
		}
	})
	f.exec(ctx, t, `UPDATE catalogue_availability_baseline_rows SET status='no-bottle',bottle_tag=NULL`)
	if err := change.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrNotFound) {
		t.Fatalf("offered after bottle withdrawal: %v", err)
	}
	// The unchanged block needs no further work under the policy lock.
	holdPolicy(ctx, t, f)
	pollCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if _, err := f.service.NextOffer(pollCtx, binding); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unchanged block queued behind a policy change: %v", err)
	}
}
