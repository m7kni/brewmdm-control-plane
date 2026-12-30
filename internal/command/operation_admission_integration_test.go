package command

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestOperationAdmissionWindows(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, deadline, state string
		output, replay        bool
		want                  error
	}{
		{name: "start within window", state: "running"},
		{name: "start at lease boundary", deadline: "lease", state: "acknowledged", want: ErrConflict},
		{name: "start at target boundary", deadline: "target", state: "expired", want: ErrConflict},
		{name: "start at session boundary", deadline: "session", state: "acknowledged", want: ErrUnauthorized},
		{name: "chunk within window", state: "running", output: true},
		{name: "chunk at session boundary", deadline: "session", state: "running", output: true, want: ErrUnauthorized},
		{name: "chunk receipt at session boundary", deadline: "session", state: "running", output: true, replay: true, want: ErrUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			harness := startOperationSchema(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			setup, binding, offer, journal := prepareAcknowledgedOperation(ctx, t, harness, "admission-window")
			start := operationStart(offer, journal, offer.PolicyIdentity, "admission-pre-state")
			var chunk protocol.OperationOutputChunkV1
			if tc.output {
				if _, err := setup.Start(ctx, binding, start); err != nil {
					t.Fatal(err)
				}
				payload := canonicalOutputSummaryPayload(t, "succeeded")
				chunk = protocol.OperationOutputChunkV1{
					OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
					OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
					PayloadDigest: encodedBytesDigest(payload), Payload: base64.RawURLEncoding.EncodeToString(payload),
				}
				if tc.replay {
					if _, err := setup.StoreOutputChunk(ctx, binding, chunk); err != nil {
						t.Fatal(err)
					}
				}
			}

			clocked, initial := operationAdmissionClock(ctx, t, harness)
			admit := func() (uint64, error) {
				receipt, err := clocked.Start(ctx, binding, start)
				return receipt.AcceptedAt, err
			}
			if tc.output {
				admit = func() (uint64, error) {
					receipt, err := clocked.StoreOutputChunk(ctx, binding, chunk)
					return receipt.AcceptedAt, err
				}
			}

			admin := harness.AdminPool()
			for _, row := range []struct{ name, query, id string }{
				{"lease", `UPDATE operation_delivery_attempts SET lease_expires_at=$1 WHERE id=$2`, offer.DeliveryAttemptID},
				{"target", `UPDATE operations SET expires_at=$1 WHERE id=$2`, offer.OperationID},
				{"session", `UPDATE device_sessions SET idle_expires_at=$1,absolute_expires_at=$1 WHERE id=$2`, binding.SessionID},
			} {
				deadline := initial.Add(3 * time.Minute)
				if row.name == tc.deadline {
					deadline = initial.Add(time.Minute)
				}
				if tag, err := admin.Exec(ctx, row.query, deadline, row.id); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("set %s deadline: %v (%s)", row.name, err, tag)
				}
			}
			tick := initial.Add(2 * time.Minute)
			acceptedAt, err := admitAfterOperationClockTick(ctx, t, admin, offer.DeliveryAttemptID, tick, admit)
			if !errors.Is(err, tc.want) {
				t.Errorf("operation admission = %v, want %v", err, tc.want)
			}
			if (acceptedAt != 0) != (tc.want == nil) {
				t.Errorf("receipt time = %d, want a receipt only on acceptance", acceptedAt)
			}
			var target, attempt string
			var started, storedChunk bool
			if err := admin.QueryRow(ctx, `SELECT target.state, attempt.state,
				EXISTS (SELECT 1 FROM operation_starts WHERE delivery_attempt_id=$1),
				EXISTS (SELECT 1 FROM operation_output_chunks WHERE delivery_attempt_id=$1)
				FROM operation_delivery_attempts attempt JOIN operation_targets target
				ON target.operation_id=attempt.operation_id AND target.endpoint_id=attempt.endpoint_id
				WHERE attempt.id=$1`, offer.DeliveryAttemptID).Scan(&target, &attempt, &started, &storedChunk); err != nil {
				t.Fatal(err)
			}
			wantStarted, wantChunk := tc.output || tc.want == nil, tc.replay || (tc.output && tc.want == nil)
			if target != tc.state || attempt != tc.state || started != wantStarted || storedChunk != wantChunk {
				t.Errorf("stored target/attempt = %s/%s, start/chunk = %t/%t; want %s/%s, %t/%t",
					target, attempt, started, storedChunk, tc.state, tc.state, wantStarted, wantChunk)
			}
		})
	}
}

// Use a pool-local database clock in the disposable schema so the test can
// advance time independently of the host and the request transaction.
func operationAdmissionClock(ctx context.Context, t *testing.T, harness *testdb.Harness) (*Store, time.Time) {
	t.Helper()
	admin := harness.AdminPool()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA fixture_clock;
		CREATE TABLE fixture_clock.wall_time (instant timestamptz NOT NULL);
		INSERT INTO fixture_clock.wall_time VALUES (pg_catalog.clock_timestamp());
		CREATE FUNCTION fixture_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
		AS 'SELECT instant FROM fixture_clock.wall_time';
		GRANT USAGE ON SCHEMA fixture_clock TO brewmdm_app;
		GRANT SELECT ON fixture_clock.wall_time TO brewmdm_app;`); err != nil {
		t.Fatal(err)
	}
	var initial time.Time
	if err := admin.QueryRow(ctx, `SELECT instant FROM fixture_clock.wall_time`).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	cfg := harness.ApplicationPool().Config()
	cfg.ConnConfig.RuntimeParams["search_path"] = "fixture_clock, pg_catalog, public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return NewStore(pool), initial
}

func admitAfterOperationClockTick(ctx context.Context, t *testing.T, admin *pgxpool.Pool, attempt string, tick time.Time, admit func() (uint64, error)) (uint64, error) {
	t.Helper()
	holder, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM operation_delivery_attempts WHERE id=$1 FOR UPDATE`, attempt); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		acceptedAt uint64
		err        error
	}
	done := make(chan outcome, 1)
	go func() {
		acceptedAt, err := admit()
		done <- outcome{acceptedAt, err}
	}()
	waitForEndpointLockWaiters(ctx, t, admin, "%FOR UPDATE OF attempt%", 1, func() string {
		select {
		case got := <-done:
			return fmt.Sprintf("operation returned before admission wait: %+v", got)
		default:
			return ""
		}
	})
	if _, err := admin.Exec(ctx, `UPDATE fixture_clock.wall_time SET instant=$1`, tick); err != nil {
		t.Fatal(err)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		return got.acceptedAt, got.err
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return 0, ctx.Err()
	}
}
