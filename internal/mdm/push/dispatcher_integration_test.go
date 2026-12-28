package push

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/push"
	"github.com/micromdm/nanomdm/push/nanopush"
)

type dispatchTestCredentials struct{ loads *int }

func (dispatchTestCredentials) Topic(context.Context) (string, error) {
	return "com.apple.mgmt.instance", nil
}
func (credentials dispatchTestCredentials) Load(context.Context) (Credential, error) {
	if credentials.loads != nil {
		*credentials.loads++
	}
	return Credential{}, errors.New("scripted external sender does not load a key")
}

func TestPostgresDispatcherRuntimeTopicGuardRecordsWithoutKeyLoad(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "wrong-topic")
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET topic='com.apple.mgmt.wrong' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	dispatchDue(t, h)
	loads := 0
	runtime, err := NewPostgresDispatcher(h.ApplicationPool(), d.recorder, dispatchTestCredentials{loads: &loads})
	if err != nil {
		t.Fatal(err)
	}
	if worked, err := runtime.RunNext(t.Context()); err != nil || !worked || loads != 0 {
		t.Fatalf("topic guard worked=%v key loads=%d error=%v", worked, loads, err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.push.routing-failure' AND subject_id=$1`, id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("routing incidents=%d error=%v", count, err)
	}
}

func dispatchHarness(t *testing.T) (*testdb.Harness, *PostgresDispatcher, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	h := testdb.StartWithSchema(t, pushDispatchSchema(t))
	id := seedPushEnrolment(ctx, t, h, "dispatch-device", time.Now().UTC())
	seedPushCertificate(ctx, t, h.ApplicationPool(), time.Now().UTC().Add(time.Hour))
	recorder, err := NewPostgresOutcomeRecorder(h.ApplicationPool(), audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewPostgresDispatcher(h.ApplicationPool(), recorder, dispatchTestCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	return h, d, id
}

func dispatchEnqueue(t *testing.T, h *testdb.Harness, id uuid.UUID, name string) {
	t.Helper()
	err := mdmcommand.NewPostgresQueue(h.ApplicationPool()).Enqueue(t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: name, RequestType: "DeviceInformation", Raw: []byte("test-command"), ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
}

func dispatchDue(t *testing.T, h *testdb.Harness) {
	t.Helper()
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch SET due_at=clock_timestamp()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
}

func dispatchClock(t *testing.T, h *testdb.Harness) time.Time {
	t.Helper()
	var now time.Time
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

func dispatchAssertRetryAndDefer(t *testing.T, h *testdb.Harness, before time.Time) {
	t.Helper()
	var valid bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT attempts=1 AND lease_id IS NULL
		AND due_at >= $1::timestamptz + interval '0.5 seconds'
		AND due_at <= clock_timestamp() + interval '1.5 seconds' FROM mdm_push_dispatch`, before).Scan(&valid); err != nil || !valid {
		t.Fatalf("persisted retry valid=%v error=%v", valid, err)
	}
	// Separate deadline persistence from scheduler timing under a loaded test host.
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch SET due_at=clock_timestamp()+interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresDispatcherCoalescesAndPersistsRetryAcrossRestart(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "first")
	dispatchDue(t, h)
	var firstDue time.Time
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT due_at FROM mdm_push_dispatch`).Scan(&firstDue); err != nil {
		t.Fatal(err)
	}
	dispatchEnqueue(t, h, id, "second")
	var keptEarliest bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT due_at=$1 AND generation=2 FROM mdm_push_dispatch`, firstDue).Scan(&keptEarliest); err != nil || !keptEarliest {
		t.Fatalf("enqueue postponed wake=%v error=%v", !keptEarliest, err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_push_dispatch`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("coalesced rows=%d error=%v", count, err)
	}
	calls := 0
	d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		calls++
		return OutcomeRetry, errors.New("scripted 503")
	}
	dispatchDue(t, h)
	before := dispatchClock(t, h)
	if worked, err := d.RunNext(t.Context()); err != nil || !worked || calls != 1 {
		t.Fatalf("dispatch worked=%v calls=%d error=%v", worked, calls, err)
	}
	dispatchAssertRetryAndDefer(t, h, before)
	restarted, err := NewPostgresDispatcher(h.ApplicationPool(), d.recorder, dispatchTestCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	restarted.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		calls++
		return OutcomeDelivered, nil
	}
	if worked, err := restarted.RunNext(t.Context()); err != nil || worked || calls != 1 {
		t.Fatalf("retry ran early worked=%v calls=%d error=%v", worked, calls, err)
	}
	dispatchDue(t, h)
	if worked, err := restarted.RunNext(t.Context()); err != nil || !worked || calls != 2 {
		t.Fatalf("restart worked=%v calls=%d error=%v", worked, calls, err)
	}
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_push_dispatch`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("completed rows=%d error=%v", count, err)
	}
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_enrolment_queue WHERE state='queued'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("wake changed command state rows=%d error=%v", count, err)
	}
}

func TestPostgresDispatcherCurrentTokenDeadOutcomeIsDurable(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "current-outcome")
	dispatchDue(t, h)
	d.send = func(ctx context.Context, c dispatchClaim, r *PostgresOutcomeRecorder) (Outcome, error) {
		return OutcomeTokenDead, r.Record(ctx, c.enrolment, OutcomeTokenDead)
	}
	if worked, err := d.RunNext(t.Context()); err != nil || !worked {
		t.Fatalf("current dispatch worked=%v error=%v", worked, err)
	}
	var enabled bool
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT enabled FROM mdm_enrolments WHERE id=$1`, id).Scan(&enabled); err != nil || enabled {
		t.Fatalf("current token-dead enabled=%v error=%v", enabled, err)
	}
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.push.token-dead' AND subject_id=$1`, id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("current token-dead events=%d error=%v", count, err)
	}
}

func TestPostgresDispatcherCredentialFaultDefersWake(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"missing", "rejected", "topic", "retry"} {
		t.Run(scenario, func(t *testing.T) {
			h, d, id := dispatchHarness(t)
			if scenario == "missing" {
				if _, err := h.MigrationPool().Exec(t.Context(), `DELETE FROM mdm_instance_credentials WHERE credential_kind='push-certificate'`); err != nil {
					t.Fatal(err)
				}
			} else {
				d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
					switch scenario {
					case "rejected":
						return OutcomeCertificateAlarm, &sendFailure{stage: "response", err: errors.New("rejected")}
					case "topic":
						return OutcomeUnknown, &sendFailure{stage: "topic", err: errors.New("unavailable")}
					default:
						return OutcomeRetry, errors.New("transport failure")
					}
				}
			}
			dispatchEnqueue(t, h, id, "first")
			dispatchDue(t, h)
			before := dispatchClock(t, h)
			if worked, err := d.RunNext(t.Context()); err != nil || !worked {
				t.Fatalf("dispatch worked=%v error=%v", worked, err)
			}
			var due time.Time
			var attempts int
			var cleared bool
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT due_at,attempts,lease_id IS NULL FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&due, &attempts, &cleared); err != nil {
				t.Fatal(err)
			}
			if attempts != 1 || !cleared {
				t.Fatalf("attempts=%d lease cleared=%v", attempts, cleared)
			}
			if scenario == "retry" {
				if !due.Before(before.Add(5 * time.Minute)) {
					t.Fatalf("transport retry due too late: %v", due.Sub(before))
				}
				return
			}
			if due.Before(before.Add(10*time.Minute)) || due.After(dispatchClock(t, h).Add(15*time.Minute)) {
				t.Fatalf("credential retry outside fixed deferral: %v", due.Sub(before))
			}
			beforeEnqueue := dispatchClock(t, h)
			dispatchEnqueue(t, h, id, "second")
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT due_at,attempts FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&due, &attempts); err != nil {
				t.Fatal(err)
			}
			if due.After(beforeEnqueue.Add(2*time.Second)) || attempts != 0 {
				t.Fatalf("new work due in %v, attempts=%d", due.Sub(beforeEnqueue), attempts)
			}
		})
	}
}

func TestPostgresDispatcherMissingCredentialKeepsBoundedRetry(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	if _, err := h.MigrationPool().Exec(t.Context(), `DELETE FROM mdm_instance_credentials WHERE credential_kind='push-certificate'`); err != nil {
		t.Fatal(err)
	}
	dispatchEnqueue(t, h, id, "awaiting-credential")
	dispatchDue(t, h)
	before := dispatchClock(t, h)
	// The real client refuses at credential loading; no provider is created.
	if worked, err := d.RunNext(t.Context()); err != nil || !worked {
		t.Fatalf("missing credential worked=%v error=%v", worked, err)
	}
	var valid bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT attempts=1 AND lease_id IS NULL
		AND due_at >= $1::timestamptz + interval '15 minutes'
		AND due_at <= clock_timestamp() + interval '15 minutes' FROM mdm_push_dispatch`, before).Scan(&valid); err != nil || !valid {
		t.Fatalf("persisted credential retry valid=%v error=%v", valid, err)
	}
	if worked, err := d.RunNext(t.Context()); err != nil || worked {
		t.Fatalf("missing credential hot retry=%v error=%v", worked, err)
	}
}

func TestPostgresDispatcherFencesStaleOutcomesAndNewWork(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name    string
		outcome Outcome
		change  string
	}{
		{"enqueue", OutcomeDelivered, "enqueue"},
		{"same-token-dead", OutcomeTokenDead, "token"},
		{"reauthenticated-same-token", OutcomeTokenDead, "reauthenticate"},
		{"same-token-routing", OutcomeRoutingAlarm, "token"},
		{"certificate-rotation", OutcomeCertificateAlarm, "certificate"},
		{"certificate-delivered", OutcomeDelivered, "certificate"},
		{"new-work-retry", OutcomeRetry, "enqueue"},
		{"expired-lease", OutcomeTokenDead, "lease"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			h, d, id := dispatchHarness(t)
			dispatchEnqueue(t, h, id, "leased")
			dispatchDue(t, h)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered, release := make(chan struct{}), make(chan struct{})
			d.send = func(ctx context.Context, c dispatchClaim, r *PostgresOutcomeRecorder) (Outcome, error) {
				close(entered)
				select {
				case <-ctx.Done():
					return OutcomeUnknown, ctx.Err()
				case <-release:
				}
				return scenario.outcome, r.Record(ctx, c.enrolment, scenario.outcome)
			}
			done := make(chan error, 1)
			go func() {
				worked, err := d.RunNext(ctx)
				if err == nil && !worked {
					err = errors.New("expected claimed wake")
				}
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("dispatch stopped before provider: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("provider was not invoked")
			}
			other, err := NewPostgresDispatcher(h.ApplicationPool(), d.recorder, dispatchTestCredentials{})
			if err != nil {
				t.Fatal(err)
			}
			other.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
				t.Error("concurrent claim reached provider")
				return OutcomeUnknown, nil
			}
			if worked, err := other.RunNext(t.Context()); worked || err != nil {
				t.Fatalf("concurrent claim worked=%v error=%v", worked, err)
			}
			switch scenario.change {
			case "enqueue":
				dispatchEnqueue(t, h, id, "newer")
			case "token":
				_, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET token_update_tally=token_update_tally+1,last_seen_at=clock_timestamp() WHERE id=$1`, id)
			case "reauthenticate":
				if _, err = h.ApplicationPool().Exec(t.Context(), `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id); err != nil {
					t.Fatal(err)
				}
				if _, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,token_hex=NULL,push_magic=NULL,last_seen_at=clock_timestamp() WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
				_, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.instance',token_hex='aa',push_magic='magic',last_seen_at=clock_timestamp() WHERE id=$1`, id)
			case "certificate":
				_, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET secret_version_locator='version/rotated',expires_at=expires_at+interval '1 day' WHERE credential_kind='push-certificate'`)
			case "lease":
				_, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch SET lease_until=clock_timestamp()-interval '1 second'`)
			}
			if err != nil {
				t.Fatal(err)
			}
			var generation int64
			var attempts int
			var due time.Time
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT generation,attempts,due_at FROM mdm_push_dispatch`).Scan(&generation, &attempts, &due); err != nil {
				t.Fatal(err)
			}
			close(release)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("dispatch did not complete")
			}
			var same, enabled bool
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT generation=$1 AND attempts=$2 AND due_at=$3 AND lease_id IS NULL FROM mdm_push_dispatch`, generation, attempts, due).Scan(&same); err != nil || !same {
				t.Fatalf("new wake changed=%v error=%v", !same, err)
			}
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT enabled FROM mdm_enrolments WHERE id=$1`, id).Scan(&enabled); err != nil || !enabled {
				t.Fatalf("stale outcome disabled enrollment=%v error=%v", !enabled, err)
			}
			var incidents int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type IN ('mdm.push.token-dead','mdm.push.routing-failure','mdm.push-certificate.rejected')`).Scan(&incidents); err != nil || incidents != 0 {
				t.Fatalf("stale incidents=%d error=%v", incidents, err)
			}
		})
	}
}

// Newer work taking over a claim is an expected race: the claim rolls back and
// is released. Only a database fault may reach the log as a failed transaction.
func TestPostgresDispatcherSupersededClaimLogsNoTransactionFailure(t *testing.T) {
	t.Parallel()
	const failed = `"event.kind":"store.transaction.failed"`
	released := func(t *testing.T, h *testdb.Harness, logs *bytes.Buffer) {
		t.Helper()
		if strings.Contains(logs.String(), failed) {
			t.Fatalf("superseded claim logged a transaction failure: %s", logs.String())
		}
		var free bool
		if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT lease_id IS NULL AND lease_until IS NULL FROM mdm_push_dispatch`).Scan(&free); err != nil || !free {
			t.Fatalf("superseded claim released=%v error=%v", free, err)
		}
	}
	harness := func(t *testing.T) (*testdb.Harness, *PostgresDispatcher, uuid.UUID, *bytes.Buffer, context.Context) {
		t.Helper()
		h, d, id := dispatchHarness(t)
		dispatchEnqueue(t, h, id, "leased")
		dispatchDue(t, h)
		logs := &bytes.Buffer{}
		return h, d, id, logs, obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(logs, nil)))
	}

	t.Run("finish", func(t *testing.T) {
		h, d, id, logs, ctx := harness(t)
		d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
			dispatchEnqueue(t, h, id, "newer")
			return OutcomeDelivered, nil
		}
		if worked, err := d.RunNext(ctx); err != nil || !worked {
			t.Fatalf("dispatch worked=%v error=%v", worked, err)
		}
		released(t, h, logs)
	})

	t.Run("outcome record", func(t *testing.T) {
		h, d, id, logs, ctx := harness(t)
		d.send = func(ctx context.Context, c dispatchClaim, r *PostgresOutcomeRecorder) (Outcome, error) {
			if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET token_update_tally=token_update_tally+1 WHERE id=$1`, id); err != nil {
				t.Error(err)
			}
			return OutcomeRoutingAlarm, r.Record(ctx, c.enrolment, OutcomeRoutingAlarm)
		}
		if worked, err := d.RunNext(ctx); err != nil || !worked {
			t.Fatalf("dispatch worked=%v error=%v", worked, err)
		}
		released(t, h, logs)
	})

	t.Run("deferred token-dead record", func(t *testing.T) {
		h, d, id, logs, ctx := harness(t)
		claim, _, err := d.claim(ctx)
		if err != nil || claim == nil {
			t.Fatalf("claim=%v error=%v", claim, err)
		}
		dispatchEnqueue(t, h, id, "newer")
		if err := d.deferTokenDead(ctx, *claim); err != nil {
			t.Fatal(err)
		}
		released(t, h, logs)
	})

	t.Run("database fault", func(t *testing.T) {
		h, d, _, logs, ctx := harness(t)
		d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
			return OutcomeDelivered, nil
		}
		if _, err := h.MigrationPool().Exec(t.Context(), `ALTER TABLE mdm_push_observations RENAME TO mdm_push_observations_absent`); err != nil {
			t.Fatal(err)
		}
		if _, err := d.RunNext(ctx); err == nil {
			t.Fatal("dispatch over a missing table succeeded")
		}
		if got := strings.Count(logs.String(), failed); got != 1 {
			t.Fatalf("database fault logged %d transaction failures, want 1: %s", got, logs.String())
		}
	})
}

func TestPostgresDispatcherCancellationRetainsRecoverableLease(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "cancelled-send")
	dispatchDue(t, h)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{})
	d.send = func(ctx context.Context, _ dispatchClaim, _ *PostgresOutcomeRecorder) (Outcome, error) {
		close(entered)
		<-ctx.Done()
		return OutcomeUnknown, ctx.Err()
	}
	done := make(chan error, 1)
	go func() { _, err := d.RunNext(ctx); done <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("send did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled send did not return")
	}
	restarted, err := NewPostgresDispatcher(h.ApplicationPool(), d.recorder, dispatchTestCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	restarted.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		calls++
		return OutcomeDelivered, nil
	}
	if worked, err := restarted.RunNext(t.Context()); err != nil || worked || calls != 0 {
		t.Fatalf("live lease reclaimed=%v calls=%d error=%v", worked, calls, err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch SET lease_until=clock_timestamp()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if worked, err := restarted.RunNext(t.Context()); err != nil || !worked || calls != 1 {
		t.Fatalf("expired lease reclaimed=%v calls=%d error=%v", worked, calls, err)
	}
}

func TestPostgresDispatcherDropsUnusableWakesWithoutProvider(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"disabled", "checked-out", "expired", "empty"} {
		t.Run(change, func(t *testing.T) {
			h, d, id := dispatchHarness(t)
			dispatchEnqueue(t, h, id, "unusable")
			dispatchDue(t, h)
			var err error
			switch change {
			case "disabled":
				_, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id)
			case "checked-out":
				_, err = h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id)
			case "expired":
				_, err = h.MigrationPool().Exec(t.Context(), `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 second'`)
			case "empty":
				_, err = h.ApplicationPool().Exec(t.Context(), `DELETE FROM mdm_enrolment_queue`)
			}
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
				calls++
				return OutcomeDelivered, nil
			}
			if worked, err := d.RunNext(t.Context()); err != nil || !worked || calls != 0 {
				t.Fatalf("cleanup worked=%v provider calls=%d error=%v", worked, calls, err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_push_dispatch`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("unusable wake rows=%d error=%v", count, err)
			}
		})
	}
}

// A delivered push retires the wake even though the command is still waiting:
// nothing re-wakes this device unless it polls for another reason (#984).
func TestPostgresDispatcherDeliveredPushLeavesQueuedCommandWithoutWake(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "delivered-queued")
	dispatchDue(t, h)
	calls := 0
	d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		calls++
		return OutcomeDelivered, nil
	}
	if worked, err := d.RunNext(t.Context()); err != nil || !worked || calls != 1 {
		t.Fatalf("dispatch worked=%v calls=%d error=%v", worked, calls, err)
	}
	var wakes, queued int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1),(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state='queued')`, id).Scan(&wakes, &queued); err != nil {
		t.Fatal(err)
	}
	if wakes != 0 || queued != 1 {
		t.Fatalf("wakes=%d queued=%d", wakes, queued)
	}
}

// An in-flight row whose response was lost neither holds nor creates a wake.
func TestPostgresDispatcherInFlightCommandHasNoWake(t *testing.T) {
	t.Parallel()
	h, d, id := dispatchHarness(t)
	dispatchEnqueue(t, h, id, "in-flight-no-wake")
	dispatchDue(t, h)
	calls := 0
	d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		calls++
		return OutcomeDelivered, nil
	}
	if worked, err := d.RunNext(t.Context()); err != nil || !worked || calls != 1 {
		t.Fatalf("dispatch worked=%v calls=%d error=%v", worked, calls, err)
	}
	tag, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolment_queue SET state='in_flight',sent_at=clock_timestamp(),attempts=attempts+1,updated_at=clock_timestamp() WHERE enrolment_id=$1 AND state='queued'`, id)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("mark in flight rows=%d error=%v", tag.RowsAffected(), err)
	}
	var wakes int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&wakes); err != nil || wakes != 0 {
		t.Fatalf("wakes=%d error=%v", wakes, err)
	}
	if worked, err := d.RunNext(t.Context()); err != nil || worked || calls != 1 {
		t.Fatalf("in-flight command caused work=%v calls=%d error=%v", worked, calls, err)
	}
}

// countingCredentials is a concurrency-safe loader that counts unseals.
type countingCredentials struct {
	mu          sync.Mutex
	loads       int
	certificate *tls.Certificate
	err         error
}

func (*countingCredentials) Topic(context.Context) (string, error) {
	return "com.apple.mgmt.instance", nil
}

func (credentials *countingCredentials) Load(context.Context) (Credential, error) {
	credentials.mu.Lock()
	defer credentials.mu.Unlock()
	credentials.loads++
	if credentials.err != nil {
		return Credential{}, credentials.err
	}
	return Credential{Certificate: credentials.certificate}, nil
}

func (credentials *countingCredentials) loadCount() int {
	credentials.mu.Lock()
	defer credentials.mu.Unlock()
	return credentials.loads
}

// pushProbe is a provider factory and provider in one: it counts providers
// built and closed, records every wake it is asked to send and how many sends
// overlapped.
type pushProbe struct {
	mu          sync.Mutex
	built       int
	closed      int
	sent        map[string]int
	inflight    int
	maxInflight int
	delay       time.Duration
	responseErr error
	transport   error
}

func (probe *pushProbe) NewPushProvider(*tls.Certificate) (push.PushProvider, error) {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	probe.built++
	return probeProvider{probe: probe}, nil
}

func (probe *pushProbe) snapshot() (built, closed, maxInflight int, sent map[string]int) {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	sent = map[string]int{}
	for token, count := range probe.sent {
		sent[token] = count
	}
	return probe.built, probe.closed, probe.maxInflight, sent
}

type probeProvider struct{ probe *pushProbe }

func (provider probeProvider) CloseIdleConnections() {
	provider.probe.mu.Lock()
	provider.probe.closed++
	provider.probe.mu.Unlock()
}

func (provider probeProvider) Push(_ context.Context, infos []*mdm.Push) (map[string]*push.Response, error) {
	probe := provider.probe
	probe.mu.Lock()
	probe.inflight++
	probe.maxInflight = max(probe.maxInflight, probe.inflight)
	delay, responseErr, transport := probe.delay, probe.responseErr, probe.transport
	probe.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	probe.mu.Lock()
	probe.inflight--
	if probe.sent == nil {
		probe.sent = map[string]int{}
	}
	probe.sent[infos[0].Token.String()]++
	probe.mu.Unlock()
	if transport != nil {
		return nil, transport
	}
	return map[string]*push.Response{infos[0].Token.String(): {Err: responseErr}}, nil
}

// seedDueWakes adds n enrolments, each with its own push token and one queued
// command, and returns their canonical tokens.
func seedDueWakes(t *testing.T, h *testdb.Harness, prefix string, first, n int) []string {
	t.Helper()
	tokens := make([]string, 0, n)
	for i := first; i < first+n; i++ {
		id := seedPushEnrolment(t.Context(), t, h, fmt.Sprintf("%s-%d", prefix, i), time.Now().UTC())
		token := fmt.Sprintf("%04x", i)
		if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET token_hex=$2 WHERE id=$1`, id, token); err != nil {
			t.Fatal(err)
		}
		dispatchEnqueue(t, h, id, fmt.Sprintf("%s-command-%d", prefix, i))
		tokens = append(tokens, token)
	}
	return tokens
}

func dispatchRows(t *testing.T, h *testdb.Harness) int {
	t.Helper()
	var rows int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_push_dispatch`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func requireEachWakeSentOnce(t *testing.T, sent map[string]int, tokens []string) {
	t.Helper()
	if len(sent) != len(tokens) {
		t.Fatalf("distinct wakes sent = %d, want %d", len(sent), len(tokens))
	}
	for _, token := range tokens {
		var count int
		for sentToken, sentCount := range sent {
			if sentToken == token {
				count = sentCount
			}
		}
		if count != 1 {
			t.Fatalf("wake for token %s sent %d times, want exactly once", token, count)
		}
	}
}

func TestPostgresDispatcherReusesProviderUntilCredentialChanges(t *testing.T) {
	t.Parallel()
	h, base, _ := dispatchHarness(t)
	credentials := &countingCredentials{certificate: fixtureCertificate(t, 1)}
	probe := &pushProbe{delay: 5 * time.Millisecond}
	d, err := newPostgresDispatcher(h.ApplicationPool(), base.recorder, credentials, probe)
	if err != nil {
		t.Fatal(err)
	}
	tokens := seedDueWakes(t, h, "reuse", 1, 50)
	dispatchDue(t, h)
	if failed := d.drain(t.Context()); failed {
		t.Fatal("dispatch workers reported a storage failure")
	}
	built, _, overlap, sent := probe.snapshot()
	if built != 1 || credentials.loadCount() != 1 {
		t.Fatalf("50 wakes under one stored certificate built %d providers and unsealed %d times, want 1 and 1", built, credentials.loadCount())
	}
	if overlap < 2 {
		t.Fatalf("at most %d sends overlapped, want concurrent workers", overlap)
	}
	requireEachWakeSentOnce(t, sent, tokens)
	if rows := dispatchRows(t, h); rows != 0 {
		t.Fatalf("%d dispatch rows remain after every wake was delivered", rows)
	}

	if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET secret_version_locator='version/test-2' WHERE credential_kind='push-certificate'`); err != nil {
		t.Fatal(err)
	}
	more := seedDueWakes(t, h, "reuse", 100, 10)
	dispatchDue(t, h)
	if failed := d.drain(t.Context()); failed {
		t.Fatal("dispatch workers reported a storage failure")
	}
	built, closed, _, sent := probe.snapshot()
	if built != 2 || closed != 1 || credentials.loadCount() != 2 {
		t.Fatalf("after a certificate change: providers built = %d, closed = %d, unseals = %d; want 2, 1 and 2", built, closed, credentials.loadCount())
	}
	requireEachWakeSentOnce(t, sent, append(tokens, more...))
	if rows := dispatchRows(t, h); rows != 0 {
		t.Fatalf("%d dispatch rows remain after every wake was delivered", rows)
	}
}

func TestPostgresDispatcherRunDeliversEveryWakeOnceAcrossWorkers(t *testing.T) {
	t.Parallel()
	h, base, _ := dispatchHarness(t)
	credentials := &countingCredentials{certificate: fixtureCertificate(t, 1)}
	probe := &pushProbe{delay: 2 * time.Millisecond}
	d, err := newPostgresDispatcher(h.ApplicationPool(), base.recorder, credentials, probe)
	if err != nil {
		t.Fatal(err)
	}
	d.cadence = 20 * time.Millisecond
	tokens := seedDueWakes(t, h, "run", 1, 120)
	dispatchDue(t, h)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	deadline := time.Now().Add(30 * time.Second)
	for dispatchRows(t, h) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run = %v", err)
	}
	built, closed, overlap, sent := probe.snapshot()
	if built != 1 || closed != 1 || overlap < 2 {
		t.Fatalf("providers built = %d, closed at stop = %d, overlapping sends = %d; want 1, 1 and at least 2", built, closed, overlap)
	}
	requireEachWakeSentOnce(t, sent, tokens)
	if rows := dispatchRows(t, h); rows != 0 {
		t.Fatalf("%d dispatch rows remain", rows)
	}
}

func TestPostgresDispatcherCachedProviderFaultsStillDeferAndRebuild(t *testing.T) {
	t.Parallel()
	rejected := fmt.Errorf("push HTTP status: 403: %w", &nanopush.JSONPushError{Reason: "BadCertificate"})
	for _, scenario := range []struct {
		name string
		set  func(*pushProbe, *countingCredentials)
		// deferral is the earliest the wake may next be due.
		deferral time.Duration
		built    int
	}{
		{name: "certificate rejected", set: func(p *pushProbe, _ *countingCredentials) { p.responseErr = rejected }, deferral: 10 * time.Minute, built: 1},
		{name: "credential unavailable", set: func(_ *pushProbe, c *countingCredentials) { c.err = errors.New("secret store unavailable") }, deferral: 10 * time.Minute, built: 0},
		{name: "transport failure", set: func(p *pushProbe, _ *countingCredentials) { p.transport = errors.New("connection reset") }, built: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			h, base, _ := dispatchHarness(t)
			credentials := &countingCredentials{certificate: fixtureCertificate(t, 1)}
			probe := &pushProbe{}
			d, err := newPostgresDispatcher(h.ApplicationPool(), base.recorder, credentials, probe)
			if err != nil {
				t.Fatal(err)
			}
			scenario.set(probe, credentials)
			seedDueWakes(t, h, "fault", 1, 1)
			dispatchDue(t, h)
			before := dispatchClock(t, h)
			if worked, err := d.RunNext(t.Context()); err != nil || !worked {
				t.Fatalf("dispatch worked=%v error=%v", worked, err)
			}
			var due time.Time
			var attempts int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT due_at,attempts FROM mdm_push_dispatch`).Scan(&due, &attempts); err != nil {
				t.Fatal(err)
			}
			if attempts != 1 || due.Before(before.Add(scenario.deferral)) {
				t.Fatalf("attempts=%d, due in %v; want one attempt deferred by at least %v", attempts, due.Sub(before), scenario.deferral)
			}
			if built, _, _, _ := probe.snapshot(); built != scenario.built {
				t.Fatalf("providers built = %d, want %d", built, scenario.built)
			}
			// The fault clears: the next wake builds a fresh provider, never reuses
			// the one that saw the fault, and is delivered.
			probe.mu.Lock()
			probe.responseErr, probe.transport = nil, nil
			probe.mu.Unlock()
			credentials.mu.Lock()
			credentials.err = nil
			credentials.mu.Unlock()
			d.pause.now = func() time.Time { return before.Add(time.Hour) }
			dispatchDue(t, h)
			if worked, err := d.RunNext(t.Context()); err != nil || !worked {
				t.Fatalf("second dispatch worked=%v error=%v", worked, err)
			}
			built, closed, _, _ := probe.snapshot()
			if built != scenario.built+1 {
				t.Fatalf("providers built = %d after recovery, want %d: a faulted provider is never reused", built, scenario.built+1)
			}
			if scenario.built == 1 && closed != 1 {
				t.Fatalf("faulted provider closed %d times, want 1", closed)
			}
			if rows := dispatchRows(t, h); rows != 0 {
				t.Fatalf("%d dispatch rows remain after recovery", rows)
			}
		})
	}
}
