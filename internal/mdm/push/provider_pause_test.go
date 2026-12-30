package push

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/micromdm/nanomdm/push/nanopush"
)

func TestOutageHoldsEveryWakeBehindOneProbe(t *testing.T) {
	t.Parallel()
	for _, status := range []int{500, 502, 503, 504, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			h, base, id := dispatchHarness(t)
			p := &pushProbe{}
			if status == 0 {
				p.transport = context.DeadlineExceeded
			} else {
				p.responseErr = fmt.Errorf("push HTTP status: %d: %w", status, &nanopush.JSONPushError{Reason: "ServiceUnavailable"})
			}
			d, err := newPostgresDispatcher(h.ApplicationPool(), base.recorder, &countingCredentials{certificate: fixtureCertificate(t, 1)}, p)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(d.providers.close)
			seedDueWakes(t, h, "outage", 1, 16)
			dispatchDue(t, h)
			if d.drain(t.Context()) {
				t.Fatal("failed to drain")
			}
			dispatchEnqueue(t, h, id, "new-during-outage")
			if d.drain(t.Context()) {
				t.Fatal("failed to hold new work")
			}
			_, _, _, sent := p.snapshot()
			var n int
			for _, count := range sent {
				n += count
			}
			if n != 1 || dispatchRows(t, h) != 17 {
				t.Fatalf("provider calls %d, pending wakes %d, want one call and 17 pending wakes", n, dispatchRows(t, h))
			}
			var backedOff int
			if err := h.ApplicationPool().QueryRow(t.Context(), "select count(*) from mdm_push_dispatch where attempts=1 and lease_id is null and due_at>clock_timestamp()+interval '14 minutes'").Scan(&backedOff); err != nil || backedOff != 1 {
				t.Fatalf("delayed wakes %d, err %v", backedOff, err)
			}
		})
	}
}

func TestDeviceRateLimitDoesNotPauseOtherDevices(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		drain       bool
		attempts    int
		minDeferral time.Duration
	}{
		{name: "initial", attempts: 1},
		{name: "capped-drain", drain: true, attempts: dispatchAttemptCap, minDeferral: 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, base, _ := dispatchHarness(t)
			p := &pushProbe{responseErr: fmt.Errorf("push HTTP status: 429: %w", &nanopush.JSONPushError{Reason: "TooManyRequests"})}
			d, err := newPostgresDispatcher(h.ApplicationPool(), base.recorder, &countingCredentials{certificate: fixtureCertificate(t, 1)}, p)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(d.providers.close)
			tokens := seedDueWakes(t, h, "rate", 1, 4)
			if tc.drain {
				// Ordinary wakes continue at the cap. Exercise both reaching it
				// and staying there, using the real jittered retry schedule.
				tag, err := h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_push_dispatch w
SET attempts=CASE WHEN e.token_hex=$2 THEN $1::int-1 ELSE $1 END
FROM mdm_enrolments e WHERE e.id=w.enrolment_id`, tc.attempts, tokens[0])
				if err != nil || tag.RowsAffected() != int64(len(tokens)) {
					t.Fatalf("seeded later attempts for %d wakes, want %d, error %v", tag.RowsAffected(), len(tokens), err)
				}
			}
			dispatchDue(t, h)
			if tc.drain {
				if d.drain(t.Context()) {
					t.Fatal("failed to drain")
				}
			} else {
				// Claim the initial wakes, which sort before any rescheduled wake.
				// An open-ended drain can claim a retry if its deadline passes.
				for i := range tokens {
					if worked, err := d.RunNext(t.Context()); err != nil || !worked {
						t.Fatalf("initial wake %d: worked=%v error=%v", i+1, worked, err)
					}
				}
			}
			_, _, _, sent := p.snapshot()
			requireEachWakeSentOnce(t, sent, tokens)
			if dispatchRows(t, h) != 4 {
				t.Fatal("rate-limited wakes lost")
			}
			// Check the actual deadlines without pinning individual jitter draws.
			// Device backoff must not look like the much longer provider pause.
			var deferred int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*)
FROM mdm_push_dispatch w JOIN mdm_push_observations o USING (enrolment_id)
WHERE w.attempts=$1 AND w.lease_id IS NULL AND w.lease_until IS NULL
  AND o.outcome='rejected' AND o.reason_class='transient'
  AND w.due_at>o.observed_at+$2::interval AND w.due_at<=statement_timestamp()+interval '5 minutes'`, tc.attempts, pgInterval(tc.minDeferral)).Scan(&deferred); err != nil || deferred != len(tokens) {
				t.Fatalf("deferred rate-limited wakes = %d, want %d, error %v", deferred, len(tokens), err)
			}
		})
	}
}

func TestProbeLimitAndRecovery(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var p providerPause
	p.now = func() time.Time { return now }
	probe, ok := p.admit()
	if !probe || !ok {
		t.Fatal("no startup probe")
	}
	p.complete(probe, OutcomeDelivered, nil)
	if probe, ok := p.admit(); !ok || probe {
		t.Fatal("healthy traffic held")
	}
	p.complete(false, OutcomeUnknown, &sendFailure{stage: "transport"})
	p.complete(false, OutcomeDelivered, nil)
	for range 96 {
		now = now.Add(15*time.Minute - time.Nanosecond)
		if _, ok := p.admit(); ok {
			t.Fatal("early retry")
		}
		now = now.Add(time.Nanosecond)
		probe, ok := p.admit()
		if !ok || !probe {
			t.Fatal("no probe at deadline")
		}
		if _, ok := p.admit(); ok {
			t.Fatal("second probe allowed")
		}
		p.complete(probe, OutcomeRetry, &sendFailure{stage: "response", providerReply: true, status: 503})
	}
	now = now.Add(15 * time.Minute)
	probe, ok = p.admit()
	if !ok || !probe {
		t.Fatal("no recovery probe")
	}
	p.complete(probe, OutcomeTokenDead, &sendFailure{stage: "response", providerReply: true, status: 410})
	if !p.ready() {
		t.Fatal("dead token prevented recovery")
	}
}

func TestProviderOutageKeepsLastRewake(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	f.sweep(due)
	now := time.Now()
	f.d.pause.now = func() time.Time { return now }
	send := f.d.send
	f.d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		return OutcomeRetry, &sendFailure{stage: "response", providerReply: true, status: 503}
	}
	for range dispatchAttemptCap + 1 {
		dispatchDue(t, f.h)
		f.dispatch(true)
		f.assertWakes(1)
		now = now.Add(time.Hour)
	}
	f.d.send = send
	dispatchDue(t, f.h)
	f.dispatch(true)
	f.assertWakes(0)
}
