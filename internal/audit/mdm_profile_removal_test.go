package audit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const (
	profileRemovalOwnerID     = "123e4567-e89b-42d3-a456-426614174031"
	profileRemovalEnrolmentID = "123e4567-e89b-42d3-a456-426614174032"
	profileRemovalCommandUUID = "123e4567-e89b-42d3-a456-426614174033"
	profileRemovalIdentifier  = "app.brewmdm.enrollment"
)

func TestMDMProfileRemovalRequestedIsClosedAndTransactionBound(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	occurredAt := time.Date(2026, time.September, 7, 21, 0, 0, 0, time.UTC)

	entry, err := audit.NewMDMProfileRemovalRequested(
		profileRemovalOwnerID,
		profileRemovalEnrolmentID,
		profileRemovalIdentifier,
		profileRemovalCommandUUID,
		occurredAt,
	)
	if err != nil {
		t.Fatalf("construct profile removal audit entry: %v", err)
	}

	rollback := errors.New("roll back removal request")
	err = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("rollback error = %v, want %v", err, rollback)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'mdm.profile-removal.requested'`).Scan(&count); err != nil {
		t.Fatalf("count rolled-back profile removal audit records: %v", err)
	}
	if count != 0 {
		t.Fatalf("rolled-back profile removal audit records = %d, want 0", count)
	}

	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append profile removal audit entry: %v", err)
	}

	var eventType, actorID, subjectID, outboxTopic string
	var auditOccurredAt time.Time
	var closedData, redactedOutbox bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT audit_event.event_type, audit_event.actor_user_id::text, audit_event.subject_id::text, audit_event.occurred_at,
		       audit_event.data = jsonb_build_object('payloadIdentifier', $1::text, 'commandUuid', $2::text),
		       outbox_event.topic,
		       outbox_event.payload = jsonb_build_object('auditEventId', audit_event.id::text)
		FROM audit_events AS audit_event
		JOIN outbox_events AS outbox_event
		  ON outbox_event.payload->>'auditEventId' = audit_event.id::text
		WHERE audit_event.event_type = 'mdm.profile-removal.requested'`,
		profileRemovalIdentifier, profileRemovalCommandUUID,
	).Scan(&eventType, &actorID, &subjectID, &auditOccurredAt, &closedData, &outboxTopic, &redactedOutbox); err != nil {
		t.Fatalf("read profile removal audit/outbox effect: %v", err)
	}
	if eventType != "mdm.profile-removal.requested" || actorID != profileRemovalOwnerID ||
		subjectID != profileRemovalEnrolmentID || !auditOccurredAt.Equal(occurredAt) || !closedData || outboxTopic != "audit.event-recorded" || !redactedOutbox {
		t.Fatalf("profile removal audit/outbox event=%q actor=%q subject=%q occurred=%s closed=%t topic=%q redacted=%t", eventType, actorID, subjectID, auditOccurredAt, closedData, outboxTopic, redactedOutbox)
	}

	for _, test := range []struct {
		name  string
		query string
		args  []any
	}{
		{
			name:  "extra data",
			query: `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ('mdm.profile-removal.requested', $1, $2, clock_timestamp(), jsonb_build_object('payloadIdentifier', $3, 'commandUuid', $4, 'extra', 'refused'))`,
			args:  []any{profileRemovalOwnerID, profileRemovalEnrolmentID, profileRemovalIdentifier, profileRemovalCommandUUID},
		},
		{
			name:  "noncanonical command UUID",
			query: `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ('mdm.profile-removal.requested', $1, $2, clock_timestamp(), jsonb_build_object('payloadIdentifier', $3, 'commandUuid', $4))`,
			args:  []any{profileRemovalOwnerID, profileRemovalEnrolmentID, profileRemovalIdentifier, strings.ToUpper(profileRemovalCommandUUID)},
		},
		{
			name:  "empty identifier",
			query: `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ('mdm.profile-removal.requested', $1, $2, clock_timestamp(), jsonb_build_object('payloadIdentifier', '', 'commandUuid', $3))`,
			args:  []any{profileRemovalOwnerID, profileRemovalEnrolmentID, profileRemovalCommandUUID},
		},
		{
			name:  "oversized identifier",
			query: `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ('mdm.profile-removal.requested', $1, $2, clock_timestamp(), jsonb_build_object('payloadIdentifier', $3, 'commandUuid', $4))`,
			args:  []any{profileRemovalOwnerID, profileRemovalEnrolmentID, strings.Repeat("a", 1025), profileRemovalCommandUUID},
		},
		{
			name:  "device actor",
			query: `INSERT INTO audit_events (event_type, actor_device_id, subject_id, occurred_at, data) VALUES ('mdm.profile-removal.requested', $1, $2, clock_timestamp(), jsonb_build_object('payloadIdentifier', $3, 'commandUuid', $4))`,
			args:  []any{profileRemovalOwnerID, profileRemovalEnrolmentID, profileRemovalIdentifier, profileRemovalCommandUUID},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, test.query, test.args...); err == nil {
				t.Fatal("database accepted an open or wrongly attributed removal audit record")
			}
		})
	}
}

func TestMDMProfileRemovalRequestedRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	if _, err := audit.NewMDMProfileRemovalRequested(profileRemovalOwnerID, profileRemovalEnrolmentID, strings.Repeat("a", 1024), profileRemovalCommandUUID, time.Now().UTC()); err != nil {
		t.Fatalf("constructor rejected maximum-length profile identifier: %v", err)
	}
	for _, test := range []struct {
		name, actor, enrolment, identifier, command string
	}{
		{"noncanonical actor", strings.ToUpper(profileRemovalOwnerID), profileRemovalEnrolmentID, profileRemovalIdentifier, profileRemovalCommandUUID},
		{"nil enrolment", profileRemovalOwnerID, "00000000-0000-0000-0000-000000000000", profileRemovalIdentifier, profileRemovalCommandUUID},
		{"empty identifier", profileRemovalOwnerID, profileRemovalEnrolmentID, "", profileRemovalCommandUUID},
		{"oversized identifier", profileRemovalOwnerID, profileRemovalEnrolmentID, strings.Repeat("a", 1025), profileRemovalCommandUUID},
		{"invalid UTF-8 identifier", profileRemovalOwnerID, profileRemovalEnrolmentID, string([]byte{0xff}), profileRemovalCommandUUID},
		{"NUL identifier", profileRemovalOwnerID, profileRemovalEnrolmentID, "app.brewmdm\x00enrollment", profileRemovalCommandUUID},
		{"noncanonical command", profileRemovalOwnerID, profileRemovalEnrolmentID, profileRemovalIdentifier, strings.ToUpper(profileRemovalCommandUUID)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := audit.NewMDMProfileRemovalRequested(test.actor, test.enrolment, test.identifier, test.command, time.Now().UTC()); err == nil {
				t.Fatal("constructor accepted invalid removal audit input")
			}
		})
	}
	if _, err := audit.NewMDMProfileRemovalRequested(profileRemovalOwnerID, profileRemovalEnrolmentID, profileRemovalIdentifier, profileRemovalCommandUUID, time.Time{}); err == nil {
		t.Fatal("constructor accepted a zero occurrence time")
	}
}
