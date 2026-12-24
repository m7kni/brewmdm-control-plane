package command

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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
	reached, resume chan struct{}
}

type pauseAfterKey struct{}

func (p *pauseAfter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, pauseAfterKey{}, strings.Contains(data.SQL, p.text))
}

func (p *pauseAfter) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(pauseAfterKey{}) != true {
		return
	}
	close(p.reached)
	select {
	case <-p.resume:
	case <-ctx.Done():
	}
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
