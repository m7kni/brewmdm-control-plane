package retention

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCommandOutputRetentionBatches(t *testing.T) {
	t.Parallel()
	app := startRetentionSchema(t).ApplicationPool()
	ctx := t.Context()
	owner, endpoint := uuid.New(), uuid.New()
	var now time.Time
	if err := app.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	execOutputFixture(t, app, `INSERT INTO users (id, role, state, created_at) VALUES ($1, 'owner', 'active', $2)`, owner, now)
	execOutputFixture(t, app, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'command output fixture', 'test', 'active', $2, $3)`, endpoint, owner, now)

	attempt := func(offeredAt time.Time, state string) (uuid.UUID, uuid.UUID) {
		invocation, delivery := uuid.New(), uuid.New()
		execOutputFixture(t, app, `INSERT INTO command_invocations (id, actor_user_id, subcommand, target_snapshot_json, request_digest, request_json, created_at)
			VALUES ($1, $2, 'list', '{}', '\x01', '{}', $3)`, invocation, owner, offeredAt)
		execOutputFixture(t, app, `INSERT INTO command_targets (invocation_id, endpoint_id, state, current_delivery_attempt_id)
			VALUES ($1, $2, $3, $4)`, invocation, endpoint, state, delivery)
		execOutputFixture(t, app, `INSERT INTO command_delivery_attempts (id, invocation_id, endpoint_id, offer_digest, offer_json, state, lease_expires_at, offered_at)
			VALUES ($1, $2, $3, '\x01', '\x01', 'completed', $4::timestamptz + interval '1 hour', $4)`, delivery, invocation, endpoint, offeredAt)
		return invocation, delivery
	}
	result := func(completedAt time.Time) uuid.UUID {
		invocation, delivery := attempt(completedAt.Add(-time.Minute), "succeeded")
		execOutputFixture(t, app, `INSERT INTO command_results (invocation_id, endpoint_id, delivery_attempt_id, offer_digest, journal_digest,
			exit_status, target_state, output_manifest_json, output_manifest_digest, output_truncated, result_digest, result_json, receipt_json, completed_at)
			VALUES ($1, $2, $3, '\x01', '\x01', 0, 'succeeded', '{}', 'fixture', false, '\x01', '\x01', '\x01', $4)`, invocation, endpoint, delivery, completedAt)
		return invocation
	}
	oldResult := result(now.Add(-4 * time.Hour))
	failure, failedAttempt := attempt(now.Add(-3*time.Hour), "failed")
	execOutputFixture(t, app, `INSERT INTO command_failure_receipts (invocation_id, endpoint_id, delivery_attempt_id, offer_digest,
		journal_digest, failure_digest, failure_json, receipt_json, accepted_at)
		VALUES ($1, $2, $3, '\x01', '\x01', '\x01', '\x01', '\x01', $4)`, failure, endpoint, failedAttempt, now.Add(-3*time.Hour))
	chunk, chunkAttempt := attempt(now.Add(-2*time.Hour), "failed")
	execOutputFixture(t, app, `INSERT INTO command_output_chunks (invocation_id, endpoint_id, delivery_attempt_id, offer_digest,
		ordinal, payload_digest, payload, chunk_json, receipt_json, accepted_at)
		VALUES ($1, $2, $3, '\x01', 0, '\x01', '\x01', '\x01', '\x01', $4)`, chunk, endpoint, chunkAttempt, now.Add(-2*time.Hour))
	freshResult := result(now.Add(-10 * time.Minute))

	service := NewService(app, &recordingAppender{})
	for _, step := range []struct {
		count int64
		left  [3]bool
	}{
		{1, [3]bool{false, true, true}},
		{1, [3]bool{false, false, true}},
		{1, [3]bool{}},
		{0, [3]bool{}},
	} {
		requireOutputSweep(t, service, step.count)
		var left [3]bool
		var fresh bool
		if err := app.QueryRow(ctx, `SELECT
			EXISTS (SELECT FROM command_results WHERE invocation_id = $1),
			EXISTS (SELECT FROM command_failure_receipts WHERE invocation_id = $2),
			EXISTS (SELECT FROM command_output_chunks WHERE invocation_id = $3),
			EXISTS (SELECT FROM command_results WHERE invocation_id = $4 AND result_json = '\x01')`,
			oldResult, failure, chunk, freshResult).Scan(&left[0], &left[1], &left[2], &fresh); err != nil {
			t.Fatal(err)
		}
		if left != step.left || !fresh {
			t.Fatalf("retained command result/failure/chunk = %v, recent result = %t; want %v and true", left, fresh, step.left)
		}
	}
}

func TestOperationOutputRetentionBatches(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	app := harness.ApplicationPool()
	ctx := t.Context()
	chunk, endpoint := seedTerminalRetentionOperation(ctx, t, harness, true)
	seedTerminalRetentionOperationEvidence(ctx, t, harness, chunk, endpoint)
	execOutputFixture(t, app, `DELETE FROM operation_result_receipts WHERE operation_id = $1`, chunk)
	execOutputFixture(t, app, `DELETE FROM operation_output_manifests WHERE operation_id = $1`, chunk)

	manifest := func(expired bool) uuid.UUID {
		operation, endpoint := seedTerminalRetentionOperation(ctx, t, harness, expired)
		if expired {
			execOutputFixture(t, app, `UPDATE operation_targets SET terminal_at = terminal_at + interval '15 minutes'
				WHERE (operation_id, endpoint_id) = ($1, $2)`, operation, endpoint)
		}
		delivery := uuid.New()
		execOutputFixture(t, app, `INSERT INTO operation_delivery_attempts (id, operation_id, endpoint_id, attempt_number,
			offer_digest, offer_json, state, offered_at, lease_expires_at, terminal_at, terminal_disposition)
			SELECT $1, operation_id, endpoint_id, 1, '\x01', '\x01', 'completed', terminal_at - interval '1 minute',
				terminal_at + interval '1 hour', terminal_at, 'succeeded'
			FROM operation_targets WHERE (operation_id, endpoint_id) = ($2, $3)`, delivery, operation, endpoint)
		execOutputFixture(t, app, `INSERT INTO operation_output_manifests (operation_id, endpoint_id, delivery_attempt_id, offer_digest,
			manifest_digest, manifest_json, chunk_digests, aggregate_payload_digest, chunk_count, redacted_bytes, capture_disposition, truncated, accepted_at)
			SELECT operation_id, endpoint_id, id, offer_digest, '\x01', '\x01', '[]', '\x01', 0, 0, 'not-captured', false, terminal_at
			FROM operation_delivery_attempts WHERE id = $1`, delivery)
		return operation
	}
	oldManifest := manifest(true)
	freshManifest := manifest(false)

	service := NewService(app, &recordingAppender{})
	for _, step := range []struct {
		count int64
		left  bool
	}{{1, true}, {1, false}, {0, false}} {
		requireOutputSweep(t, service, step.count)
		var chunkLeft, manifestLeft, fresh bool
		if err := app.QueryRow(ctx, `SELECT
			EXISTS (SELECT FROM operation_output_chunks WHERE operation_id = $1),
			EXISTS (SELECT FROM operation_output_manifests WHERE operation_id = $2),
			EXISTS (SELECT FROM operation_output_manifests WHERE operation_id = $3 AND manifest_json = '\x01')`,
			chunk, oldManifest, freshManifest).Scan(&chunkLeft, &manifestLeft, &fresh); err != nil {
			t.Fatal(err)
		}
		if chunkLeft || manifestLeft != step.left || !fresh {
			t.Fatalf("retained operation chunk/manifest = %t/%t, recent manifest = %t; want false/%t and true", chunkLeft, manifestLeft, fresh, step.left)
		}
	}
}

func execOutputFixture(t *testing.T, app *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := app.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("seed output fixture: %v", err)
	}
}

func requireOutputSweep(t *testing.T, service *Service, want int64) {
	t.Helper()
	result, err := service.Run(t.Context(), RunInput{RunID: uuid.NewString(), Class: CommandOutput, Policy: testPolicy{window: time.Hour, batch: 1}})
	if err != nil {
		t.Fatalf("run output sweep: %v", err)
	}
	if got := result.AffectedCount(); got != want {
		t.Fatalf("output sweep affected %d rows, want %d", got, want)
	}
}
