package command

import (
	"context"
	"errors"
	"testing"
	"time"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A live session must not authorize a terminal result after an existing row-lock
// wait has carried the decision past its committed idle or absolute deadline.
func TestResultRejectsSessionExpiryAcrossLockWaits(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"idle_expires_at", "absolute_expires_at"} {
		for _, locked := range []string{"target", "key", "session", "attempt"} {
			t.Run(boundary+"/"+locked, func(t *testing.T) {
				harness := startOperationSchema(t)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				service, binding, offer, start := prepareRunningOperation(ctx, t, harness, "expiry")
				post := encodedDigest("post-state-expiry")
				report := seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, start.PolicyIdentity, encodedDigest("pre-state-expiry"), &post, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
				input := protocol.OperationResultV1{
					OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
					OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
					JournalDigest: encodedDigest("terminal-expiry"), PostStateDigest: &post, ContainmentReportDigest: report, CompletedAt: testUnixNow(),
					OutputManifest: protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil)},
				}
				var lastSeen time.Time
				if err := harness.AdminPool().QueryRow(ctx, `SELECT last_seen_at FROM managed_endpoints WHERE id=$1`, binding.EndpointID).Scan(&lastSeen); err != nil {
					t.Fatal(err)
				}
				// Commit the deadline before the blocker exists; no concurrent authority
				// mutation or uncommitted deadline can explain the rejection.
				deadlineUpdate := `UPDATE device_sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1`
				if boundary == "absolute_expires_at" {
					// The schema requires idle <= absolute; equal deadlines exercise
					// the absolute boundary without violating session invariants.
					deadlineUpdate = `UPDATE device_sessions SET idle_expires_at=statement_timestamp()+interval '3 seconds',absolute_expires_at=statement_timestamp()+interval '3 seconds' WHERE id=$1`
				}
				if _, err := harness.AdminPool().Exec(ctx, deadlineUpdate, binding.SessionID); err != nil {
					t.Fatal(err)
				}
				blocker, err := harness.AdminPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = blocker.Rollback(context.Background()) }()
				var pid int
				if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
					t.Fatal(err)
				}
				query, id := `SELECT 1 FROM operation_targets WHERE operation_id=$1 FOR UPDATE`, offer.OperationID
				switch locked {
				case "key":
					query, id = `SELECT 1 FROM device_keys WHERE id=$1 FOR UPDATE`, binding.KeyID
				case "session":
					query, id = `SELECT 1 FROM device_sessions WHERE id=$1 FOR UPDATE`, binding.SessionID
				case "attempt":
					query, id = `SELECT 1 FROM operation_delivery_attempts WHERE id=$1 FOR UPDATE`, offer.DeliveryAttemptID
				}
				if _, err := blocker.Exec(ctx, query, id); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { _, err := service.AcceptResult(ctx, binding, input); done <- err }()
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				for {
					var waiting, live bool
					if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))), (SELECT idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp() FROM device_sessions WHERE id=$2)`, pid, binding.SessionID).Scan(&waiting, &live); err != nil {
						t.Fatal(err)
					}
					if waiting {
						if !live {
							t.Fatal("session expired before observed production lock wait")
						}
						break
					}
					select {
					case err := <-done:
						t.Fatalf("result did not wait: %v", err)
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-ticker.C:
					}
				}
				t.Log("observed production result blocked with committed session deadline still live")
				for {
					var expired bool
					if err := harness.AdminPool().QueryRow(ctx, `SELECT `+boundary+`<=clock_timestamp() FROM device_sessions WHERE id=$1`, binding.SessionID).Scan(&expired); err != nil {
						t.Fatal(err)
					}
					if expired {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-ticker.C:
					}
				}
				if err := blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					if !errors.Is(err, ErrUnauthorized) {
						t.Fatalf("result after observed wait and database expiry = %v, want unauthorized", err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				var afterSeen time.Time
				if err := harness.AdminPool().QueryRow(ctx, `SELECT last_seen_at FROM managed_endpoints WHERE id=$1`, binding.EndpointID).Scan(&afterSeen); err != nil {
					t.Fatal(err)
				}
				if !afterSeen.Equal(lastSeen) {
					t.Fatal("refusal committed authoritative activity")
				}
				var target, attempt string
				var effects int
				if err := harness.AdminPool().QueryRow(ctx, `SELECT target.state,attempt.state,
     (SELECT count(*) FROM operation_result_receipts WHERE operation_id=$1)+
     (SELECT count(*) FROM homebrew_package_operation_evidence WHERE operation_id=$1)+
     (SELECT count(*) FROM operation_output_manifests WHERE operation_id=$1)+
     (SELECT count(*) FROM operation_output_chunks WHERE operation_id=$1)+
     (SELECT count(*) FROM outbox_events outbox JOIN audit_events event ON event.id=(outbox.payload->>'auditEventId')::uuid WHERE event.event_type='operation.target.terminal' AND event.data->>'operationId'=$1::text)+
     (SELECT count(*) FROM audit_events WHERE event_type='operation.target.terminal' AND data->>'operationId'=$1::text)
     FROM operation_targets target JOIN operation_delivery_attempts attempt ON attempt.id=target.current_delivery_attempt_id WHERE target.operation_id=$1`, offer.OperationID).Scan(&target, &attempt, &effects); err != nil {
					t.Fatal(err)
				}
				if target != "running" || attempt != "running" || effects != 0 {
					t.Fatalf("refusal left terminal effects: target=%s attempt=%s effects=%d", target, attempt, effects)
				}
			})
		}
	}
}
