package maintenance

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestTransientRetentionDeletesExpiredProfileIntentActorSessionWithoutLosingReceipt(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID, enrolmentID, assignmentID, receiptID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	channelID := "retention-profile-" + uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed actor: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years' + interval '1 hour', clock_timestamp() - interval '2 years' + interval '1 hour')`, sessionID, userID, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatalf("seed expired actor session: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version) VALUES ($1, 'macOS', '14.0')`, channelID); err != nil {
		t.Fatalf("seed profile device: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, $2, $2, 'device', 'com.apple.mgmt.test', 'magic', 'aa', true, 1)`, enrolmentID, channelID); err != nil {
		t.Fatalf("seed profile enrolment: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments (id, enrolment_id, profile_identifier, desired_present, desired_route, route_reason, route_input_digest, generation, transition_state) VALUES ($1, $2, 'com.example.retention', false, 'imperative', 'imperative_capability_unavailable', $3, 1, 'absent')`, assignmentID, enrolmentID, bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatalf("seed profile assignment: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_intent_receipts (id, idempotency_digest, request_fingerprint, assignment_id, generation, actor_user_id, actor_session_id, authority, desired_present, authorised_profile_set_digest) VALUES ($1, $2, $3, $4, 1, $5, $6, 'native_owner', false, $7)`, receiptID, bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 32), assignmentID, userID, sessionID, bytes.Repeat([]byte{6}, 32)); err != nil {
		t.Fatalf("seed durable profile intent receipt: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET authority_receipt_id=$2 WHERE id=$1`, assignmentID, receiptID); err != nil {
		t.Fatalf("bind assignment to intent receipt: %v", err)
	}
	task := RetentionTask{TaskDomain: DomainTransient, Service: retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{}), Class: retention.TransientAuthDeviceState, Policy: transientRetentionPolicy(1000)}
	if err := task.Run(ctx, uuid.NewString(), 10); err != nil {
		t.Fatalf("transient retention with profile intent provenance: %v", err)
	}
	var sessions, receipts int
	var actorSessionID, assignedReceiptID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions WHERE id=$1), (SELECT count(*) FROM mdm_profile_intent_receipts WHERE id=$2), (SELECT actor_session_id FROM mdm_profile_intent_receipts WHERE id=$2), (SELECT authority_receipt_id FROM mdm_profile_assignments WHERE id=$3)`, sessionID, receiptID, assignmentID).Scan(&sessions, &receipts, &actorSessionID, &assignedReceiptID); err != nil {
		t.Fatalf("read retention and profile intent receipt: %v", err)
	}
	if sessions != 0 || receipts != 1 || actorSessionID != sessionID || assignedReceiptID != receiptID {
		t.Fatalf("retention result sessions=%d receipts=%d actorSessionEqual=%t assignmentReceiptEqual=%t", sessions, receipts, actorSessionID == sessionID, assignedReceiptID == receiptID)
	}
}
