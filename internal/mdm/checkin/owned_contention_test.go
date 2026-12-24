package checkin

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// lockWaitContext bounds a lock-state wait by the caller's context deadline or, for a
// context without one, by the test binary's own deadline (leaving room to clean up, but
// never more than half of what remains). How long a contender takes to reach its lock
// depends on host load, so the wait has no fixed window of its own: it ends on the
// observed state, on an early return of the contender, or here.
func lockWaitContext(ctx context.Context, t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	if _, bounded := ctx.Deadline(); !bounded {
		if deadline, ok := t.Deadline(); ok {
			return context.WithDeadline(ctx, deadline.Add(-min(30*time.Second, time.Until(deadline)/2)))
		}
	}
	return ctx, func() {}
}

// contenderReturned reports (non-empty) that the goroutine feeding ch has returned. A
// contender cannot legitimately return while the lock it waits for is held, so a wait
// that sees it fails at once and names the contender instead of running to a deadline.
// Only the status and error are reported, never a reply body.
func contenderReturned[T any](name string, ch <-chan T) func() string {
	return func() string {
		select {
		case v := <-ch:
			switch r := any(v).(type) {
			case signedReply:
				return fmt.Sprintf("%s returned status=%d err=%v", name, r.status, r.err)
			case error:
				return fmt.Sprintf("%s returned %v", name, r)
			default:
				return fmt.Sprintf("%s returned", name)
			}
		default:
			return ""
		}
	}
}

// awaitLockState polls observed until it reports true. The wait is event-driven: it ends
// on the observed state, on any early reporter naming a contender that returned first, or
// when the context (or the test binary's deadline) expires. awaiting names the awaited state.
func awaitLockState(ctx context.Context, t *testing.T, awaiting string, early []func() string, observed func(context.Context) (bool, error)) {
	t.Helper()
	ctx, cancel := lockWaitContext(ctx, t)
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		ok, err := observed(ctx)
		if err != nil {
			if ctx.Err() != nil {
				t.Fatalf("did not observe %s: %v", awaiting, ctx.Err())
			}
			t.Fatal(err)
		}
		if ok {
			return
		}
		for _, report := range early {
			if returned := report(); returned != "" {
				t.Fatalf("%s before %s", returned, awaiting)
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("did not observe %s: %v", awaiting, ctx.Err())
		case <-tick.C:
		}
	}
}

// Observe the EXACT request backend, not an unrelated waiter or a Go callback. early
// names the contender's result channel(s) so a request that returns first fails at once.
func awaitOwnedPIDWait(ctx context.Context, t *testing.T, h *testdb.Harness, pid uint32, fragment string, early ...func() string) {
	t.Helper()
	awaitLockState(ctx, t, "the owned backend waiting on "+fragment, early, func(ctx context.Context) (bool, error) {
		var query string
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE((SELECT wait_event_type='Lock' FROM pg_stat_activity WHERE pid=$1),false),COALESCE((SELECT query FROM pg_stat_activity WHERE pid=$1),'')`, pid).Scan(&waiting, &query); err != nil {
			return false, err
		}
		return waiting && strings.Contains(query, fragment), nil
	})
}

func awaitOwnedRollback(ctx context.Context, t *testing.T, h *testdb.Harness, pid uint32) {
	t.Helper()
	awaitLockState(ctx, t, "the cancelled owner releasing its outer transaction", nil, func(ctx context.Context) (bool, error) {
		var released bool
		err := h.AdminPool().QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND xact_start IS NOT NULL)`, pid).Scan(&released)
		return released, err
	})
}

func TestOwnedInitialTokenHeldPrefixStaleAndCancelMatrix(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"channel-signer", "lineage-signer", "envelope", "credential-head", "sync-head", "cancel-at-head"} {
		t.Run(which, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			seedOwnedIssuedADE(t, graph)
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			var pid uint32
			var challenge, signer []byte
			if err := f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid(),i.challenge_sha256,i.certificate_sha256 FROM mdm_issued_profile_identities i JOIN mdm_scep_identities s USING(certificate_sha256) WHERE s.device_channel_id=$1`, f.channel).Scan(&pid, &challenge, &signer); err != nil {
				t.Fatal(err)
			}
			channel, err := f.h.MigrationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = channel.Rollback(f.ctx) }()
			if err = mdmboundary.LockDeviceChannel(f.ctx, channel, f.channel); err != nil {
				t.Fatal(err)
			}
			// BMC-0338: the sync-state fence precedes the channel lock, so a sync
			// head change is held before the request and observed at the fence.
			firstWait := "pg_advisory_xact_lock"
			if which == "sync-head" {
				if _, err = channel.Exec(f.ctx, `SELECT 1 FROM mdm_ade_sync_state WHERE server_id='owned-server' FOR UPDATE`); err != nil {
					t.Fatal(err)
				}
				firstWait = "mdm_ade_sync_state"
			}
			ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
			defer cancel()
			result := make(chan signedReply, 1)
			token := raceToken(t, f.channel, "held-prefix")
			token.UnlockToken = []byte("must-rollback-with-activation")
			go func() { result <- runSignedCheckin(ctx, graph.transport, token) }()
			awaitOwnedPIDWait(f.ctx, t, f.h, pid, firstWait, contenderReturned("signed request", result))
			holder := channel
			if which != "channel-signer" && which != "sync-head" {
				holder, err = f.h.MigrationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = holder.Rollback(f.ctx) }()
				switch which {
				case "lineage-signer":
					err = mdmboundary.LockProfileLineage(f.ctx, holder, challenge)
				case "envelope":
					_, err = holder.Exec(f.ctx, `SELECT 1 FROM instance_dek_envelopes WHERE singleton FOR UPDATE`)
				case "credential-head", "cancel-at-head":
					_, err = holder.Exec(f.ctx, `SELECT 1 FROM mdm_instance_credentials WHERE credential_kind='ade-token' FOR UPDATE`)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err = channel.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				fragment := "pg_advisory_xact_lock"
				if which == "envelope" {
					fragment = "instance_dek_envelopes"
				}
				if which == "credential-head" || which == "cancel-at-head" {
					fragment = "mdm_instance_credentials"
				}
				awaitOwnedPIDWait(f.ctx, t, f.h, pid, fragment, contenderReturned("signed request", result))
			}
			if which == "cancel-at-head" {
				cancel()
				select {
				case reply := <-result:
					if reply.err == nil {
						t.Fatal("cancelled request unexpectedly returned HTTP success")
					}
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
				awaitOwnedRollback(f.ctx, t, f.h, pid)
				if err = holder.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				switch which {
				case "channel-signer", "lineage-signer":
					_, err = holder.Exec(f.ctx, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, signer)
				case "envelope":
					_, err = holder.Exec(f.ctx, `UPDATE instance_dek_envelopes SET envelope_revision=envelope_revision+1 WHERE singleton`)
				case "credential-head":
					_, err = holder.Exec(f.ctx, `UPDATE mdm_instance_credentials SET server_name='changed-after-observed-head-wait' WHERE credential_kind='ade-token'`)
				case "sync-head":
					_, err = holder.Exec(f.ctx, `UPDATE mdm_ade_sync_state SET bridge_receipt_id=NULL WHERE server_id='owned-server'`)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err = holder.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case reply := <-result:
					if reply.err != nil || len(reply.body) != 0 {
						t.Fatalf("stale token transport err=%v bytes=%d", reply.err, len(reply.body))
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			var rolledBack bool
			if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT b.state='authenticated' AND b.actual_enrolment_id IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled) AND NOT EXISTS(SELECT 1 FROM mdm_issued_access_rights r JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE e.device_channel_id=$1) AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock') FROM mdm_ade_enrolment_bridges b WHERE b.claimed_udid=$1`, f.channel).Scan(&rolledBack); err != nil || !rolledBack {
				t.Fatal("stale/cancelled held-prefix owner left tentative UUID/rights/unlock/activation", err)
			}
		})
	}
}

func TestOwnedInitialTokenRollsBackEscrowAndCoreWriteFaults(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"escrow", "activation"} {
		t.Run(stage, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			seedOwnedIssuedADE(t, graph)
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			sql := `CREATE FUNCTION owned_write_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture escrow write refusal'; END $$; CREATE TRIGGER owned_write_fault BEFORE INSERT ON mdm_device_escrow FOR EACH ROW EXECUTE FUNCTION owned_write_fault()`
			want := 200 // Existing TokenUpdate transport degrades non-auth storage errors.
			if stage == "activation" {
				sql = `CREATE FUNCTION owned_write_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state='active' THEN RAISE EXCEPTION 'fixture core write refusal'; END IF; RETURN NEW; END $$; CREATE TRIGGER owned_write_fault BEFORE UPDATE ON mdm_ade_enrolment_bridges FOR EACH ROW EXECUTE FUNCTION owned_write_fault()`
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, sql); err != nil {
				t.Fatal(err)
			}
			token := raceToken(t, f.channel, "write-fault")
			token.UnlockToken = []byte("uncommitted-unlock")
			requireSignedStatus(f.ctx, t, graph.transport, token, want)
			var exact bool
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT b.state='authenticated' AND b.actual_enrolment_id IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1) AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock') AND NOT EXISTS(SELECT 1 FROM mdm_ade_bridge_events e WHERE e.challenge_sha256=b.challenge_sha256 AND e.kind='activated') FROM mdm_ade_enrolment_bridges b WHERE b.claimed_udid=$1`, f.channel).Scan(&exact); err != nil || !exact {
				t.Fatal("native/escrow/core write fault left partial state or activated event", err)
			}
		})
	}
}

func TestOwnedRTSPlanChangeAfterObservedRowWait(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "plan-wait")
	f.eligible(t, "plan-wait")
	plan := f.plan(t, id, "plan-wait", cert, true)
	var pid uint32
	if err := f.service.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	channel, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = channel.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, channel, "plan-wait"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	go func() { done <- runSignedCheckin(ctx, transport, rtsRequest("plan-wait")) }()
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "pg_advisory_xact_lock", contenderReturned("signed request", done))
	holder, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if _, err = holder.Exec(f.ctx, `SELECT 1 FROM mdm_return_to_service_plans WHERE id=$1 FOR UPDATE`, plan); err != nil {
		t.Fatal(err)
	}
	if err = channel.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "mdm_return_to_service_plans", contenderReturned("signed request", done))
	if _, err = holder.Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET state='revoked',terminal_at=clock_timestamp() WHERE id=$1`, plan); err != nil {
		t.Fatal(err)
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		requirePolicyEmpty(t, reply, 400)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var unchanged bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state='revoked' AND EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$1) AND NOT EXISTS(SELECT 1 FROM audit_events WHERE data->>'planId'=$1::text) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("stale plan waiter consumed/deleted/audited replacement metadata", err)
	}
}
