package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type recordingAppender struct{ got audit.Entry }

func (a *recordingAppender) Append(_ context.Context, _ audit.Transaction, entry audit.Entry) error {
	a.got = entry
	return nil
}

func TestPostgresAppenderIsAppendOnlyAndTransactionBound(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	appender := audit.NewPostgresAppender()
	entry, err := audit.NewDeviceEnrollmentCompleted(audit.Server(), "123e4567-e89b-42d3-a456-426614174005")
	if err != nil {
		t.Fatalf("construct completed enrollment audit entry: %v", err)
	}

	want := errors.New("roll back audit")
	err = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("transaction error = %v, want rollback cause", err)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT count(*) FROM audit_events").Scan(&count); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if count != 0 {
		t.Fatalf("rolled-back audit event persisted: %d", count)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return appender.Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append audit event: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE audit_events SET event_type = 'user.bootstrapped'"); err == nil {
		t.Fatal("application role could mutate append-only audit events")
	}
}

func TestHomebrewInventoryAcceptedIsServerAttributedAndCoupledToOutbox(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	collectedAt := time.Date(2026, time.August, 4, 18, 0, 0, 0, time.UTC)
	acceptedAt := collectedAt.Add(time.Minute)
	entry, err := audit.NewHomebrewInventoryObservationAccepted(
		audit.Server(),
		"123e4567-e89b-42d3-a456-426614174006",
		"123e4567-e89b-42d3-a456-426614174007",
		collectedAt,
		acceptedAt,
		audit.InventoryProjectionBaseline,
	)
	if err != nil {
		t.Fatalf("construct inventory audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append inventory audit entry: %v", err)
	}

	var eventType, subjectID, topic, receiptID, projectionOutcome string
	var actorID *string
	var occurredAt, createdAt, availableAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT audit_event.event_type, audit_event.actor_user_id::text,
		       audit_event.subject_id::text, audit_event.occurred_at,
		       audit_event.data->>'receiptId', audit_event.data->>'projectionOutcome',
		       outbox_event.topic, outbox_event.created_at, outbox_event.available_at
		FROM audit_events AS audit_event
		JOIN outbox_events AS outbox_event
		  ON outbox_event.payload->>'auditEventId' = audit_event.id::text`).
		Scan(&eventType, &actorID, &subjectID, &occurredAt, &receiptID, &projectionOutcome, &topic, &createdAt, &availableAt); err != nil {
		t.Fatalf("read inventory audit/outbox effect: %v", err)
	}
	if eventType != "homebrew-inventory-observation-accepted" || actorID != nil ||
		subjectID != "123e4567-e89b-42d3-a456-426614174006" ||
		receiptID != "123e4567-e89b-42d3-a456-426614174007" ||
		projectionOutcome != "baseline" || topic != "audit.event-recorded" ||
		!occurredAt.Equal(acceptedAt) || !createdAt.Equal(acceptedAt) || !availableAt.Equal(acceptedAt) {
		t.Fatalf("inventory audit/outbox effect event=%q actor=%v subject=%q receipt=%q outcome=%q topic=%q times=%s/%s/%s", eventType, actorID, subjectID, receiptID, projectionOutcome, topic, occurredAt, createdAt, availableAt)
	}
}

func TestHomebrewInventoryAcceptedRejectsNoncanonicalIdentity(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.August, 4, 18, 0, 0, 0, time.UTC)
	for _, identity := range []string{
		"123E4567-E89B-42D3-A456-426614174006",
		"00000000-0000-0000-0000-000000000000",
	} {
		if _, err := audit.NewHomebrewInventoryObservationAccepted(
			audit.Server(), identity, "123e4567-e89b-42d3-a456-426614174007",
			now, now, audit.InventoryProjectionBaseline,
		); err == nil {
			t.Fatalf("accepted device identity %q", identity)
		}
		if _, err := audit.NewHomebrewInventoryObservationAccepted(
			audit.Server(), "123e4567-e89b-42d3-a456-426614174006", identity,
			now, now, audit.InventoryProjectionBaseline,
		); err == nil {
			t.Fatalf("accepted receipt identity %q", identity)
		}
	}
}

func TestHomebrewInventoryAuditDatabaseRejectsOpenData(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	deviceID := "123e4567-e89b-42d3-a456-426614174006"
	receiptID := "123e4567-e89b-42d3-a456-426614174007"
	acceptedAt := time.Date(2026, time.August, 4, 18, 1, 0, 0, time.UTC)
	tests := []struct {
		name string
		data string
	}{
		{name: "null outcome", data: `{"schemaVersion":1,"receiptId":"` + receiptID + `","collectedAt":"2026-08-04T18:00:00Z","acceptedAt":"2026-08-04T18:01:00Z","projectionOutcome":null}`},
		{name: "invalid collected time", data: `{"schemaVersion":1,"receiptId":"` + receiptID + `","collectedAt":"not-a-time","acceptedAt":"2026-08-04T18:01:00Z","projectionOutcome":"baseline"}`},
		{name: "mismatched accepted time", data: `{"schemaVersion":1,"receiptId":"` + receiptID + `","collectedAt":"2026-08-04T18:00:00Z","acceptedAt":"2026-08-04T18:02:00Z","projectionOutcome":"baseline"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO audit_events (event_type, subject_id, occurred_at, data)
				VALUES ('homebrew-inventory-observation-accepted', $1, $2, $3::jsonb)`,
				deviceID, acceptedAt, test.data); err == nil {
				t.Fatal("database accepted invalid inventory audit data")
			}
		})
	}
}

func TestHomebrewContainmentViolationIsServerAttributedAndRedacted(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	acceptedAt := time.Date(2026, time.August, 5, 0, 0, 0, 0, time.UTC)
	deviceID := "123e4567-e89b-42d3-a456-426614174010"
	executionID := "123e4567-e89b-42d3-a456-426614174011"
	entry, err := audit.NewHomebrewContainmentRecorded(
		audit.Server(), deviceID, executionID, acceptedAt, audit.ContainmentBreach,
	)
	if err != nil {
		t.Fatalf("construct containment audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append containment audit entry: %v", err)
	}

	var eventType, subjectID, outcome, gotExecutionID string
	var actorID *string
	var occurredAt, createdAt, availableAt time.Time
	var closedData, redactedOutbox bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT audit_event.event_type, audit_event.actor_user_id::text,
		       audit_event.subject_id::text, audit_event.occurred_at,
		       audit_event.data->>'executionId', audit_event.data->>'outcome',
		       audit_event.data = jsonb_build_object(
		           'executionId', $1::text, 'outcome', 'containment-breach'::text),
		       outbox_event.created_at, outbox_event.available_at,
		       outbox_event.payload = jsonb_build_object('auditEventId', audit_event.id::text)
		FROM audit_events AS audit_event
		JOIN outbox_events AS outbox_event
		  ON outbox_event.payload->>'auditEventId' = audit_event.id::text
		WHERE audit_event.event_type = 'homebrew.containment-violation'`, executionID).
		Scan(&eventType, &actorID, &subjectID, &occurredAt, &gotExecutionID, &outcome,
			&closedData, &createdAt, &availableAt, &redactedOutbox); err != nil {
		t.Fatalf("read containment audit/outbox effect: %v", err)
	}
	if eventType != "homebrew.containment-violation" || actorID != nil ||
		subjectID != deviceID || gotExecutionID != executionID || outcome != "containment-breach" ||
		!closedData || !redactedOutbox || !occurredAt.Equal(acceptedAt) ||
		!createdAt.Equal(acceptedAt) || !availableAt.Equal(acceptedAt) {
		t.Fatalf("containment audit/outbox effect event=%q actor=%v subject=%q execution=%q outcome=%q closed=%t redacted=%t times=%s/%s/%s", eventType, actorID, subjectID, gotExecutionID, outcome, closedData, redactedOutbox, occurredAt, createdAt, availableAt)
	}
}

func TestOperationAuditEntriesPersistClosedFactsAndRedactedOutbox(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()

	ownerID := "123e4567-e89b-42d3-a456-426614174101"
	operationID := "123e4567-e89b-42d3-a456-426614174102"
	endpointID := "123e4567-e89b-42d3-a456-426614174103"
	attemptID := "123e4567-e89b-42d3-a456-426614174104"
	scheduleCreatedID := "123e4567-e89b-42d3-a456-426614174105"
	scheduleCancelledID := "123e4567-e89b-42d3-a456-426614174106"
	scheduleMaterializedID := "123e4567-e89b-42d3-a456-426614174107"
	scheduleFailedID := "123e4567-e89b-42d3-a456-426614174108"
	scheduleExpiredID := "123e4567-e89b-42d3-a456-426614174109"
	materializedOperationID := "123e4567-e89b-42d3-a456-42661417410a"
	now := time.Date(2026, time.August, 6, 10, 0, 0, 0, time.UTC)

	entries := []audit.Entry{}
	for _, build := range []func() (audit.Entry, error){
		func() (audit.Entry, error) { return audit.NewOperationCreated(ownerID, operationID, now) },
		func() (audit.Entry, error) { return audit.NewOperationCancelled(ownerID, operationID, now) },
		func() (audit.Entry, error) {
			return audit.NewOperationTargetTerminal(audit.Server(), operationID, endpointID, audit.OperationTargetFailed, audit.OperationTerminalPolicyChanged, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationTargetDeadLettered(audit.Server(), operationID, endpointID, attemptID, audit.OperationTerminalAttemptsExhausted, now)
		},
		func() (audit.Entry, error) { return audit.NewOperationScheduleCreated(ownerID, scheduleCreatedID, now) },
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleCancelled(ownerID, scheduleCancelledID, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleMaterialized(audit.Server(), scheduleMaterializedID, new(uuid.MustParse(materializedOperationID)), nil, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleTerminated(audit.Server(), scheduleFailedID, audit.OperationScheduleFailedState, audit.OperationScheduleCreatorAuthorityUnavailable, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleTerminated(audit.Server(), scheduleExpiredID, audit.OperationScheduleExpiredState, audit.OperationScheduleWindowExpired, now)
		},
	} {
		entry, err := build()
		if err != nil {
			t.Fatalf("construct operation audit entry: %v", err)
		}
		entries = append(entries, entry)
	}
	for _, entry := range entries {
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return audit.NewPostgresAppender().Append(ctx, tx, entry)
		}); err != nil {
			t.Fatalf("append operation audit entry: %v", err)
		}
	}

	rows, err := harness.ApplicationPool().Query(ctx, `
		SELECT event.event_type, COALESCE(event.actor_user_id::text, ''),
		       event.subject_id::text, event.occurred_at, event.data,
		       outbox.payload = jsonb_build_object('auditEventId', event.id::text)
		FROM audit_events AS event
		JOIN outbox_events AS outbox ON outbox.payload->>'auditEventId' = event.id::text
		WHERE event.event_type LIKE 'operation.%'
		ORDER BY event.event_type`)
	if err != nil {
		t.Fatalf("read operation audit facts: %v", err)
	}
	defer rows.Close()
	want := []struct {
		eventType string
		actor     string
		subject   string
		data      string
	}{
		{"operation.cancelled", ownerID, operationID, `{}`},
		{"operation.created", ownerID, operationID, `{}`},
		{"operation.schedule.cancelled", ownerID, scheduleCancelledID, `{}`},
		{"operation.schedule.created", ownerID, scheduleCreatedID, `{}`},
		{"operation.schedule.expired", "", scheduleExpiredID, `{"reason":"window-expired"}`},
		{"operation.schedule.failed", "", scheduleFailedID, `{"reason":"creator-authority-unavailable"}`},
		{"operation.schedule.materialized", "", scheduleMaterializedID, `{"operationId":"` + materializedOperationID + `"}`},
		{"operation.target.dead-lettered", "", endpointID, `{"deliveryAttemptId":"` + attemptID + `","operationId":"` + operationID + `","terminalDisposition":"attempts-exhausted"}`},
		{"operation.target.terminal", "", endpointID, `{"operationId":"` + operationID + `","targetState":"failed","terminalDisposition":"policy-changed"}`},
	}
	for _, expected := range want {
		if !rows.Next() {
			t.Fatal("missing operation audit event")
		}
		var eventType, actor, subject, data string
		var occurredAt time.Time
		var redacted bool
		if err := rows.Scan(&eventType, &actor, &subject, &occurredAt, &data, &redacted); err != nil {
			t.Fatalf("scan operation audit event: %v", err)
		}
		var gotData, wantData map[string]string
		if err := json.Unmarshal([]byte(data), &gotData); err != nil {
			t.Fatalf("decode stored operation audit data: %v", err)
		}
		if err := json.Unmarshal([]byte(expected.data), &wantData); err != nil {
			t.Fatalf("decode expected operation audit data: %v", err)
		}
		if eventType != expected.eventType || actor != expected.actor || subject != expected.subject || !occurredAt.Equal(now) || !reflect.DeepEqual(gotData, wantData) || !redacted {
			t.Fatalf("operation audit event = (%q, %q, %q, %s, %q, redacted=%t), want (%q, %q, %q, %s, %q, true)", eventType, actor, subject, occurredAt, data, redacted, expected.eventType, expected.actor, expected.subject, now, expected.data)
		}
	}
	if rows.Next() {
		t.Fatal("unexpected additional operation audit event")
	}
}

func TestOperationAuditEntriesRollbackWithBusinessTransaction(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	entry, err := audit.NewOperationTargetTerminal(
		audit.Server(),
		"123e4567-e89b-42d3-a456-426614174111",
		"123e4567-e89b-42d3-a456-426614174112",
		audit.OperationTargetAuthorityRevoked,
		audit.OperationTerminalAuthorityRevoked,
		time.Date(2026, time.August, 6, 10, 1, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatalf("construct operation terminal audit entry: %v", err)
	}
	want := errors.New("roll back operation state")
	err = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("rollback error = %v, want %v", err, want)
	}
	var auditCount, outboxCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_events WHERE event_type LIKE 'operation.%'),
		       (SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded')`).Scan(&auditCount, &outboxCount); err != nil {
		t.Fatalf("read rolled-back operation audit effects: %v", err)
	}
	if auditCount != 0 || outboxCount != 0 {
		t.Fatalf("operation audit escaped rollback: audit=%d outbox=%d", auditCount, outboxCount)
	}
}

func TestOperationAuditConstructorsAndDatabaseRejectOpenFacts(t *testing.T) {
	t.Parallel()
	ownerID := "123e4567-e89b-42d3-a456-426614174121"
	operationID := "123e4567-e89b-42d3-a456-426614174122"
	endpointID := "123e4567-e89b-42d3-a456-426614174123"
	attemptID := "123e4567-e89b-42d3-a456-426614174124"
	now := time.Date(2026, time.August, 6, 10, 2, 0, 0, time.UTC)
	for _, build := range []func() (audit.Entry, error){
		func() (audit.Entry, error) {
			return audit.NewOperationCreated(strings.ToUpper(ownerID), operationID, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationCancelled(ownerID, operationID, now.In(time.FixedZone("not-utc", 3600)))
		},
		func() (audit.Entry, error) {
			return audit.NewOperationTargetTerminal(nil, operationID, endpointID, audit.OperationTargetFailed, audit.OperationTerminalPolicyChanged, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationTargetTerminal(audit.Server(), operationID, endpointID, "queued", audit.OperationTerminalPolicyChanged, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationTargetTerminal(audit.Server(), operationID, endpointID, audit.OperationTargetFailed, "unbounded-error", now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationTargetDeadLettered(audit.Server(), operationID, endpointID, attemptID, audit.OperationTerminalLeaseLost, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleCreated(ownerID, strings.ToUpper(operationID), now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleMaterialized(nil, operationID, new(uuid.MustParse(endpointID)), nil, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleMaterialized(audit.Server(), operationID, nil, nil, now)
		},
		func() (audit.Entry, error) {
			started := uuid.MustParse(endpointID)
			return audit.NewOperationScheduleMaterialized(audit.Server(), operationID, &started, &started, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleTerminated(audit.Server(), operationID, audit.OperationScheduleFailedState, audit.OperationScheduleWindowExpired, now)
		},
		func() (audit.Entry, error) {
			return audit.NewOperationScheduleTerminated(audit.Server(), operationID, audit.OperationScheduleExpiredState, audit.OperationScheduleMaterializationConflict, now)
		},
	} {
		if _, err := build(); err == nil {
			t.Fatal("operation constructor accepted an invalid or open audit fact")
		}
	}

	harness := startAuditSchema(t)
	ctx := context.Background()
	for _, invalid := range []struct {
		name      string
		eventType string
		actor     any
		subject   string
		data      string
	}{
		{"created missing Owner actor", "operation.created", nil, operationID, `{}`},
		{"terminal has Owner actor", "operation.target.terminal", ownerID, endpointID, `{"operationId":"` + operationID + `","targetState":"failed","terminalDisposition":"policy-changed"}`},
		{"terminal unbounded state", "operation.target.terminal", nil, endpointID, `{"operationId":"` + operationID + `","targetState":"queued","terminalDisposition":"policy-changed"}`},
		{"terminal unbounded disposition", "operation.target.terminal", nil, endpointID, `{"operationId":"` + operationID + `","targetState":"failed","terminalDisposition":"caller-error"}`},
		{"dead letter wrong disposition", "operation.target.dead-lettered", nil, endpointID, `{"operationId":"` + operationID + `","deliveryAttemptId":"` + attemptID + `","terminalDisposition":"lease-lost"}`},
		{"dead letter caller data", "operation.target.dead-lettered", nil, endpointID, `{"operationId":"` + operationID + `","deliveryAttemptId":"` + attemptID + `","terminalDisposition":"attempts-exhausted","command":"brew install"}`},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data)
				VALUES ($1, $2, $3, $4, $5::jsonb)`, invalid.eventType, invalid.actor, invalid.subject, now, invalid.data); err == nil {
				t.Fatal("database accepted an invalid or open operation audit fact")
			}
		})
	}
}

func TestHomebrewContainmentRecordedUsesNonViolationVocabulary(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	acceptedAt := time.Date(2026, time.August, 5, 0, 1, 0, 0, time.UTC)
	entry, err := audit.NewHomebrewContainmentRecorded(
		audit.Server(),
		"123e4567-e89b-42d3-a456-426614174012",
		"123e4567-e89b-42d3-a456-426614174013",
		acceptedAt,
		audit.ContainmentExecutedContained,
	)
	if err != nil {
		t.Fatalf("construct recorded containment entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append recorded containment entry: %v", err)
	}
	var eventType, outcome string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT event_type, data->>'outcome' FROM audit_events`).Scan(&eventType, &outcome); err != nil {
		t.Fatalf("read recorded containment event: %v", err)
	}
	if eventType != "homebrew.containment-recorded" || outcome != "executed-contained" {
		t.Fatalf("recorded containment event = %q/%q", eventType, outcome)
	}
}

func TestPolicyActivatedIsOwnerAttributedAndClosed(t *testing.T) {
	t.Parallel()
	if _, err := audit.NewPolicyActivated(
		"00000000-0000-0000-0000-000000000000",
		"123e4567-e89b-42d3-a456-426614174009",
	); err == nil {
		t.Fatal("policy activation accepted a nil owner identity")
	}
	harness := startAuditSchema(t)
	ctx := context.Background()
	ownerID := "123e4567-e89b-42d3-a456-426614174008"
	policyID := "123e4567-e89b-42d3-a456-426614174009"
	entry, err := audit.NewPolicyActivated(ownerID, policyID)
	if err != nil {
		t.Fatalf("construct policy audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append policy audit entry: %v", err)
	}
	var eventType, actorID, subjectID string
	var emptyData bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT event_type, actor_user_id::text, subject_id::text, data = '{}'::jsonb
		FROM audit_events WHERE event_type = 'policy.activated'`).
		Scan(&eventType, &actorID, &subjectID, &emptyData); err != nil {
		t.Fatalf("read policy audit entry: %v", err)
	}
	if eventType != "policy.activated" || actorID != ownerID || subjectID != policyID || !emptyData {
		t.Fatalf("policy audit entry = %q/%q/%q empty=%t", eventType, actorID, subjectID, emptyData)
	}
}

func TestHomebrewMirrorAssignmentPublishedRequiresOwnerAndAssignment(t *testing.T) {
	for _, candidate := range []struct {
		name         string
		ownerID      string
		assignmentID string
	}{
		{name: "nil owner", ownerID: "00000000-0000-0000-0000-000000000000", assignmentID: "123e4567-e89b-42d3-a456-426614174009"},
		{name: "nil assignment", ownerID: "123e4567-e89b-42d3-a456-426614174008", assignmentID: "00000000-0000-0000-0000-000000000000"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if _, err := audit.NewHomebrewMirrorAssignmentPublished(candidate.ownerID, candidate.assignmentID); err == nil {
				t.Fatal("mirror assignment audit constructor accepted a nil identity")
			}
		})
	}
	entry, err := audit.NewHomebrewMirrorAssignmentPublished("123e4567-e89b-42d3-a456-426614174008", "123e4567-e89b-42d3-a456-426614174009")
	if err != nil {
		t.Fatalf("construct mirror assignment audit entry: %v", err)
	}
	appender := &recordingAppender{}
	if err := appender.Append(context.Background(), nil, entry); err != nil {
		t.Fatalf("append mirror assignment audit entry: %v", err)
	}
}

func TestDeviceUpdateRingAssignmentIsActorAttributedAndClosed(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	actorID := "123e4567-e89b-42d3-a456-426614174008"
	deviceID := "123e4567-e89b-42d3-a456-426614174009"
	occurredAt := time.Now().UTC()
	entry, err := audit.NewDeviceUpdateRingAssigned(actorID, deviceID, "early", occurredAt)
	if err != nil {
		t.Fatalf("construct update-ring audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append update-ring audit entry: %v", err)
	}
	var eventType, actor, subject, ring string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT event_type, actor_user_id::text, subject_id::text, data->>'ring'
		FROM audit_events WHERE event_type = 'device.update-ring.assigned'`).Scan(&eventType, &actor, &subject, &ring); err != nil {
		t.Fatalf("read update-ring audit entry: %v", err)
	}
	if eventType != "device.update-ring.assigned" || actor != actorID || subject != deviceID || ring != "early" {
		t.Fatalf("update-ring audit = %q %q %q %q", eventType, actor, subject, ring)
	}
	for _, invalidRing := range []string{"", "general", "EARLY"} {
		if _, err := audit.NewDeviceUpdateRingAssigned(actorID, deviceID, invalidRing, occurredAt); err == nil {
			t.Fatalf("accepted invalid update ring %q", invalidRing)
		}
	}
}

func TestPostgresAppenderCouplesAuditAndOutboxToBusinessEffect(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	appender := audit.NewPostgresAppender()
	if _, err := harness.AdminPool().Exec(ctx, `CREATE TABLE audit_business_effects (id integer PRIMARY KEY)`); err != nil {
		t.Fatalf("create business-effect table: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `GRANT SELECT, INSERT ON audit_business_effects TO brewmdm_app`); err != nil {
		t.Fatalf("grant business-effect table access: %v", err)
	}

	want := errors.New("rollback coupled operation")
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO audit_business_effects (id) VALUES (1)`); err != nil {
			return err
		}
		if err := appender.Append(ctx, tx, audit.FoundationEvent(audit.FoundationStarted)); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("rollback transaction error = %v, want rollback cause", err)
	}
	for _, table := range []string{"audit_business_effects", "audit_events", "outbox_events"} {
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("rolled-back %s escaped business transaction: %d", table, count)
		}
	}

	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO audit_business_effects (id) VALUES (1)`); err != nil {
			return err
		}
		return appender.Append(ctx, tx, audit.FoundationEvent(audit.FoundationStarted))
	}); err != nil {
		t.Fatalf("commit coupled operation: %v", err)
	}
	var auditID, topic, payloadAuditID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT audit_event.id, outbox_event.topic, outbox_event.payload->>'auditEventId'
		FROM audit_events AS audit_event
		JOIN outbox_events AS outbox_event ON outbox_event.payload->>'auditEventId' = audit_event.id::text`).Scan(&auditID, &topic, &payloadAuditID); err != nil {
		t.Fatalf("read coupled audit/outbox rows: %v", err)
	}
	if auditID == "" || topic != "audit.event-recorded" || payloadAuditID != auditID {
		t.Fatalf("unexpected coupled audit/outbox records: audit=%q topic=%q payload=%q", auditID, topic, payloadAuditID)
	}
}

// startAuditSchema returns a harness holding the lean audit fragment subset
// and its MDM key prerequisites, built without the migration ledger, on its own
// clone of the binary's template.
func startAuditSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000194_mdm_profile_removal_audit.sql", "000000000310_mdm_declaration_operator_audit.sql"} {
		// #nosec G304 -- name is selected only from the static test-owned list above.
		content, err := os.ReadFile("../../db/schema/" + name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	// Schema 194's receipt is intentionally foreign-keyed to these immutable
	// MDM identities. The audit fixture needs only their exact key shape.
	files["000000000021_mdm_profile_removal_test_prerequisites.sql"] = &fstest.MapFile{Data: []byte(`
CREATE TABLE mdm_enrolments (id uuid PRIMARY KEY);
CREATE TABLE mdm_commands (id uuid PRIMARY KEY);
`)}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestFrozenAppendSignatureAcceptsOnlyAuditOwnedEntries(t *testing.T) {
	t.Parallel()

	entry := audit.FoundationEvent(audit.FoundationStarted)
	appender := &recordingAppender{}
	var contract audit.Appender = appender
	if err := contract.Append(context.Background(), nil, entry); err != nil {
		t.Fatalf("Append() error = %v", err)
	}
	if reflect.TypeOf(appender.got).PkgPath() != "github.com/m7kni/brewmdm-control-plane/internal/audit" {
		t.Fatalf("entry implementation is not audit-owned: %T", appender.got)
	}
}

func TestFoundationEventCannotConstructAuthEvents(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("FoundationEvent accepted an auth event")
		}
	}()
	_ = audit.FoundationEvent(audit.UserAuthenticated)
}

func TestAuditEventDatabaseShapesAreEnforced(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	var first, second string
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('owner', 'active') RETURNING id`).Scan(&first); err != nil {
		t.Fatalf("create first user: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('admin', 'active') RETURNING id`).Scan(&second); err != nil {
		t.Fatalf("create second user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('user.bootstrapped', clock_timestamp())`); err == nil {
		t.Fatal("database accepted user.bootstrapped without a subject")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at) VALUES ('foundation.started', $1, $2, clock_timestamp())`, first, second); err == nil {
		t.Fatal("database accepted foundation.started facts")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at) VALUES ('user.authenticated', $1, $2, clock_timestamp())`, first, second); err == nil {
		t.Fatal("database accepted authenticated event with differing actor and subject")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('device.enrollment.completed', clock_timestamp())`); err == nil {
		t.Fatal("database accepted completed enrollment without a device subject")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at) VALUES ('device.enrollment.completed', $1, $2, clock_timestamp())`, first, second); err == nil {
		t.Fatal("database accepted a user actor for server-completed enrollment")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('device.authentication.anomaly', clock_timestamp())`); err == nil {
		t.Fatal("database accepted authentication anomaly without a device subject")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at) VALUES ('device.authentication.anomaly', $1, $2, clock_timestamp())`, first, second); err == nil {
		t.Fatal("database accepted a user actor for device authentication anomaly")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, subject_id, occurred_at) VALUES ('device.enrollment.claim-consumed', $1, clock_timestamp())`, second); err == nil {
		t.Fatal("database accepted the removed claim-consumed audit vocabulary")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at, data) VALUES ('foundation.started', clock_timestamp(), jsonb_build_object('callerData', 'forbidden'))`); err == nil {
		t.Fatal("database accepted caller audit data")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO outbox_events (topic, payload, created_at, available_at) VALUES ('audit.event-recorded', jsonb_build_object('auditEventId', gen_random_uuid()::text, 'callerData', 'forbidden'), clock_timestamp(), clock_timestamp())`); err == nil {
		t.Fatal("database accepted caller outbox data")
	}
}

func TestDevelopmentAuthenticationUseAcceptsOnlyClosedAuditFacts(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	var ownerID string
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('owner', 'active') RETURNING id`).Scan(&ownerID); err != nil {
		t.Fatalf("create Owner: %v", err)
	}
	entry, err := audit.NewDevelopmentAuthenticationUsed(ownerID, audit.DevelopmentAuthenticationAccepted)
	if err != nil {
		t.Fatalf("construct development authentication audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append closed development-authentication audit facts: %v", err)
	}
	var eventType, subjectID, data string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT event_type, subject_id::text, data::text
FROM audit_events WHERE event_type = 'development.authentication.used'`).Scan(&eventType, &subjectID, &data); err != nil {
		t.Fatalf("read development authentication audit event: %v", err)
	}
	if eventType != "development.authentication.used" || subjectID != ownerID || data != `{"outcome": "accepted"}` {
		t.Fatalf("development authentication event = (%q, %q, %q)", eventType, subjectID, data)
	}
	if _, err := audit.NewDevelopmentAuthenticationUsed(ownerID, "unknown"); err == nil {
		t.Fatal("constructor accepted open development authentication outcome")
	}
}

func TestDeviceRetirementAuditContainsOnlyActorAndBoundedCount(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	var ownerID string
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('owner', 'active') RETURNING id`).Scan(&ownerID); err != nil {
		t.Fatalf("create Owner: %v", err)
	}
	entry, err := audit.NewDeviceRetirementCompleted(ownerID, 2)
	if err != nil {
		t.Fatalf("construct retirement audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append retirement audit entry: %v", err)
	}
	var actor string
	var subjectAbsent, closedData bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT actor_user_id::text, subject_id IS NULL,
		data = '{"retiredCount": 2}'::jsonb FROM audit_events WHERE event_type='device.retirement.completed'`).Scan(&actor, &subjectAbsent, &closedData); err != nil {
		t.Fatalf("read retirement audit: %v", err)
	}
	if actor != ownerID || !subjectAbsent || !closedData {
		t.Fatalf("retirement audit actor=%q subjectAbsent=%t closedData=%t", actor, subjectAbsent, closedData)
	}
	if _, err := audit.NewDeviceRetirementCompleted(ownerID, 0); err == nil {
		t.Fatal("constructor accepted zero retirement count")
	}
}

func TestAuthAuditConstructorsPersistExactFacts(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	var userID string
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('owner', 'active') RETURNING id`).Scan(&userID); err != nil {
		t.Fatalf("create user: %v", err)
	}
	endpointID := "123e4567-e89b-42d3-a456-426614174002"
	entries := []audit.Entry{}
	for _, build := range []func() (audit.Entry, error){
		func() (audit.Entry, error) { return audit.NewUserAuthenticated(userID) },
		func() (audit.Entry, error) {
			return audit.NewDeviceEnrollmentCompleted(audit.Server(), endpointID)
		},
		func() (audit.Entry, error) { return audit.NewDeviceKeyRotated(endpointID) },
		func() (audit.Entry, error) { return audit.NewDeviceAuthorityRevoked(userID, endpointID) },
	} {
		entry, err := build()
		if err != nil {
			t.Fatalf("construct audit entry: %v", err)
		}
		entries = append(entries, entry)
	}
	appender := audit.NewPostgresAppender()
	for _, entry := range entries {
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return appender.Append(ctx, tx, entry) }); err != nil {
			t.Fatalf("append audit entry: %v", err)
		}
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT event_type, COALESCE(actor_user_id::text, ''), COALESCE(subject_id::text, '') FROM audit_events WHERE event_type <> 'foundation.started' ORDER BY occurred_at, id`)
	if err != nil {
		t.Fatalf("read audit facts: %v", err)
	}
	defer rows.Close()
	want := [][3]string{{"user.authenticated", userID, userID}, {"device.enrollment.completed", "", endpointID}, {"device.key.rotated", "", endpointID}, {"device.authority.revoked", userID, endpointID}}
	for _, expected := range want {
		if !rows.Next() {
			t.Fatal("missing audit event")
		}
		var got [3]string
		if err := rows.Scan(&got[0], &got[1], &got[2]); err != nil {
			t.Fatalf("scan audit fact: %v", err)
		}
		if got != expected {
			t.Fatalf("audit fact = %q, want %q", got, expected)
		}
	}
}

func TestRetentionPolicyChangedAuditPersistsOnlyActorAndRevision(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	actorID := "123e4567-e89b-42d3-a456-426614174041"
	entry, err := audit.NewRetentionPolicyChanged(actorID, 2, time.Now().UTC())
	if err != nil {
		t.Fatalf("construct retention policy audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append retention policy audit entry: %v", err)
	}
	var eventType, actor, data string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT event_type, actor_user_id::text, data::text
		FROM audit_events WHERE event_type = 'retention.policy.changed'`).Scan(&eventType, &actor, &data); err != nil {
		t.Fatalf("read retention policy audit entry: %v", err)
	}
	if eventType != "retention.policy.changed" || actor != actorID || data != `{"revision": 2}` {
		t.Fatalf("retention policy audit = %q %q %q", eventType, actor, data)
	}
	for _, invalid := range []struct {
		actor    string
		revision uint64
		at       time.Time
	}{{strings.ToUpper(actorID), 2, time.Now().UTC()}, {actorID, 0, time.Now().UTC()}, {actorID, 2, time.Time{}}} {
		if _, err := audit.NewRetentionPolicyChanged(invalid.actor, invalid.revision, invalid.at); err == nil {
			t.Fatal("accepted invalid retention policy audit entry")
		}
	}
}

func TestDeviceAuditEntriesDoNotAcceptCallerData(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	deviceID := "123e4567-e89b-42d3-a456-426614174003"
	entry, err := audit.NewDeviceEnrollmentCompleted(audit.Server(), deviceID)
	if err != nil {
		t.Fatalf("construct completed enrollment audit entry: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append completed enrollment audit entry: %v", err)
	}
	var dataEmpty, payloadIsAuditID bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT audit_event.data = '{}'::jsonb,
		       outbox_event.payload = jsonb_build_object('auditEventId', audit_event.id::text)
		FROM audit_events AS audit_event
		JOIN outbox_events AS outbox_event ON outbox_event.payload->>'auditEventId' = audit_event.id::text
		WHERE audit_event.event_type = 'device.enrollment.completed'`).Scan(&dataEmpty, &payloadIsAuditID); err != nil {
		t.Fatalf("read completed enrollment audit/outbox records: %v", err)
	}
	if !dataEmpty || !payloadIsAuditID {
		t.Fatalf("completed enrollment audit/outbox exposed caller data: data empty=%t payload audit ID=%t", dataEmpty, payloadIsAuditID)
	}
}

func TestDeviceEnrollmentCompletionRequiresServerActor(t *testing.T) {
	t.Parallel()

	var noActor audit.ServerActor
	if _, err := audit.NewDeviceEnrollmentCompleted(noActor, "123e4567-e89b-42d3-a456-426614174004"); err == nil {
		t.Fatal("completed enrollment accepted a missing server actor")
	}
}

type insertingAppender struct{}

func (insertingAppender) Append(ctx context.Context, tx audit.Transaction, _ audit.Entry) error {
	_, err := tx.Exec(ctx, "INSERT INTO audit_append_probe (value) VALUES ('must-roll-back')")
	return err
}

func TestAppenderUsesTheSuppliedBusinessTransaction(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	if _, err := harness.AdminPool().Exec(ctx, "CREATE TABLE audit_append_probe (value text NOT NULL)"); err != nil {
		t.Fatalf("create audit probe: %v", err)
	}

	want := errors.New("roll back business effect")
	err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := (insertingAppender{}).Append(ctx, tx, audit.FoundationEvent(audit.FoundationStarted)); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("WithTx() error = %v, want rollback cause", err)
	}

	var count int
	if err := harness.AdminPool().QueryRow(ctx, "SELECT count(*) FROM audit_append_probe").Scan(&count); err != nil {
		t.Fatalf("read audit probe: %v", err)
	}
	if count != 0 {
		t.Fatalf("audit append escaped business rollback: count=%d", count)
	}
}
