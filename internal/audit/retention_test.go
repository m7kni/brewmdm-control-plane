package audit_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	retention "github.com/m7kni/brewmdm-control-plane/internal/retentioncontract"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestRetentionMaintenanceAppenderRecordsClosedServerFactAndOutbox(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	appender := audit.NewRetentionMaintenanceAppender()
	var contract retention.Appender = appender
	cutoffAt := time.Date(2026, time.August, 5, 1, 0, 0, 0, time.UTC)
	completedAt := cutoffAt.Add(time.Minute)
	record := retention.AuditRecord{
		RunID: uuid.NewString(), Class: retention.RawInventoryEvidence,
		CutoffAt: cutoffAt, AffectedCount: 3, CompletedAt: completedAt,
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return contract.AppendRetentionMaintenance(ctx, tx, record)
	}); err != nil {
		t.Fatalf("append retention maintenance audit: %v", err)
	}

	var eventType string
	var actorID, subjectID *string
	var occurredAt, createdAt, availableAt time.Time
	var closedData, redactedOutbox bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT audit_event.event_type, audit_event.actor_user_id::text, audit_event.subject_id::text,
		       audit_event.occurred_at, outbox_event.created_at, outbox_event.available_at,
		       audit_event.data = jsonb_build_object(
		           'schemaVersion', 1,
		           'runId', $1::text,
		           'class', 'raw-inventory-evidence',
		           'cutoffAt', $2::text,
		           'affectedCount', 3,
		           'completedAt', $3::text),
		       outbox_event.payload = jsonb_build_object('auditEventId', audit_event.id::text)
		FROM audit_events AS audit_event
		JOIN outbox_events AS outbox_event
		  ON outbox_event.payload->>'auditEventId' = audit_event.id::text
		WHERE audit_event.event_type = 'retention.maintenance.completed'`,
		record.RunID, cutoffAt.Format(time.RFC3339Nano), completedAt.Format(time.RFC3339Nano)).
		Scan(&eventType, &actorID, &subjectID, &occurredAt, &createdAt, &availableAt, &closedData, &redactedOutbox); err != nil {
		t.Fatalf("read retention audit/outbox records: %v", err)
	}
	if eventType != "retention.maintenance.completed" || actorID != nil || subjectID != nil ||
		!occurredAt.Equal(completedAt) || !createdAt.Equal(completedAt) || !availableAt.Equal(completedAt) ||
		!closedData || !redactedOutbox {
		t.Fatalf("retention audit/outbox = event=%q actor=%v subject=%v times=%s/%s/%s closed=%t redacted=%t", eventType, actorID, subjectID, occurredAt, createdAt, availableAt, closedData, redactedOutbox)
	}

	if _, err := harness.AdminPool().Exec(ctx, `CREATE TABLE retention_deletion_probe (id integer PRIMARY KEY)`); err != nil {
		t.Fatalf("create retention deletion probe: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO retention_deletion_probe (id) VALUES (1)`); err != nil {
		t.Fatalf("seed retention deletion probe: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `GRANT SELECT, DELETE ON retention_deletion_probe TO brewmdm_app`); err != nil {
		t.Fatalf("grant retention deletion probe: %v", err)
	}
	rolledBack := record
	rolledBack.RunID = uuid.NewString()
	want := errors.New("rollback retention maintenance")
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM retention_deletion_probe WHERE id = 1`); err != nil {
			return err
		}
		if err := appender.AppendRetentionMaintenance(ctx, tx, rolledBack); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("rollback transaction error = %v, want %v", err, want)
	}
	var probeRows, auditRows, outboxRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM retention_deletion_probe),
			(SELECT count(*) FROM audit_events WHERE data->>'runId' = $1),
			(SELECT count(*) FROM outbox_events AS outbox JOIN audit_events AS audit_event ON outbox.payload->>'auditEventId' = audit_event.id::text WHERE audit_event.data->>'runId' = $1)
	`, rolledBack.RunID).Scan(&probeRows, &auditRows, &outboxRows); err != nil {
		t.Fatalf("read rolled-back retention effects: %v", err)
	}
	if probeRows != 1 || auditRows != 0 || outboxRows != 0 {
		t.Fatalf("rolled-back retention effects escaped transaction: deletion=%d audit=%d outbox=%d", probeRows, auditRows, outboxRows)
	}
}

func TestRetentionMaintenanceAuditRejectsInvalidClosedShapes(t *testing.T) {
	t.Parallel()
	cutoffAt := time.Date(2026, time.August, 5, 1, 0, 0, 0, time.UTC)
	valid := retention.AuditRecord{
		RunID: "123e4567-e89b-42d3-a456-426614174020", Class: retention.RawInventoryEvidence,
		CutoffAt: cutoffAt, AffectedCount: 0, CompletedAt: cutoffAt,
	}
	tests := []struct {
		name   string
		mutate func(*retention.AuditRecord)
	}{
		{name: "noncanonical run ID", mutate: func(record *retention.AuditRecord) { record.RunID = "123E4567-E89B-42D3-A456-426614174020" }},
		{name: "unsupported class", mutate: func(record *retention.AuditRecord) { record.Class = retention.Class("unsupported") }},
		{name: "negative affected count", mutate: func(record *retention.AuditRecord) { record.AffectedCount = -1 }},
		{name: "non UTC cutoff", mutate: func(record *retention.AuditRecord) { record.CutoffAt = cutoffAt.In(time.FixedZone("offset", 3600)) }},
		{name: "cutoff after completion", mutate: func(record *retention.AuditRecord) { record.CutoffAt = record.CompletedAt.Add(time.Nanosecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record := valid
			test.mutate(&record)
			if _, err := audit.NewRetentionMaintenanceCompleted(audit.Server(), record); err == nil {
				t.Fatal("accepted invalid retention maintenance audit record")
			}
		})
	}
}

func TestRetentionMaintenanceAppenderRecordsOperationRetentionClasses(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	appender := audit.NewRetentionMaintenanceAppender()
	completedAt := time.Date(2026, time.August, 7, 12, 0, 0, 0, time.UTC)
	classes := []retention.Class{
		retention.CommandOutput,
		retention.OperationDeliveryAttempts,
		retention.Operations,
	}
	for index, class := range classes {
		record := retention.AuditRecord{
			RunID: uuid.NewString(), Class: class, CutoffAt: completedAt.Add(-time.Hour),
			AffectedCount: int64(index), CompletedAt: completedAt,
		}
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return appender.AppendRetentionMaintenance(ctx, tx, record)
		}); err != nil {
			t.Fatalf("append %q retention audit: %v", class, err)
		}
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*)
		FROM audit_events
		WHERE event_type = 'retention.maintenance.completed'
		  AND data->>'class' = ANY($1::text[])
	`, []string{string(retention.CommandOutput), string(retention.OperationDeliveryAttempts), string(retention.Operations)}).Scan(&count); err != nil {
		t.Fatalf("count operation retention audit events: %v", err)
	}
	if count != len(classes) {
		t.Fatalf("operation retention audit events = %d, want %d", count, len(classes))
	}
}

func TestRetentionMaintenanceAppenderRecordsEndpointLogRetentionClasses(t *testing.T) {
	t.Parallel()
	harness := startEndpointLogAuditSchema(t)
	ctx := context.Background()
	appender := audit.NewRetentionMaintenanceAppender()
	completedAt := time.Date(2026, time.August, 17, 12, 0, 0, 0, time.UTC)
	classes := []retention.Class{
		retention.EndpointLogDiagnostic,
		retention.EndpointLogAudit,
	}
	for index, class := range classes {
		record := retention.AuditRecord{
			RunID: uuid.NewString(), Class: class, CutoffAt: completedAt.Add(-time.Hour),
			AffectedCount: int64(index), CompletedAt: completedAt,
		}
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return appender.AppendRetentionMaintenance(ctx, tx, record)
		}); err != nil {
			t.Fatalf("append %q retention audit: %v", class, err)
		}
	}

	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*)
		FROM audit_events
		WHERE event_type = 'retention.maintenance.completed'
		  AND data->>'class' = ANY($1::text[])
	`, []string{string(retention.EndpointLogDiagnostic), string(retention.EndpointLogAudit)}).Scan(&count); err != nil {
		t.Fatalf("count endpoint-log retention audit events: %v", err)
	}
	if count != len(classes) {
		t.Fatalf("endpoint-log retention audit events = %d, want %d", count, len(classes))
	}
}

// startEndpointLogAuditSchema returns a harness holding the endpoint-log audit
// fragment subset, built without the migration ledger, on its own clone of the
// binary's template.
func startEndpointLogAuditSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{
		"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql",
		"000000000040_endpoint_device.sql", "000000000143_endpoint_log_stream.sql",
	} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- name is selected only from the static test-owned list above.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build endpoint-log audit schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestRetentionMaintenanceAuditDatabaseRejectsOpenData(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	runID := "123e4567-e89b-42d3-a456-426614174021"
	completedAt := time.Date(2026, time.August, 5, 2, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		data string
	}{
		{name: "extra data", data: `{"schemaVersion":1,"runId":"` + runID + `","class":"raw-inventory-evidence","cutoffAt":"2026-08-05T01:00:00Z","affectedCount":0,"completedAt":"2026-08-05T02:00:00Z","payload":"forbidden"}`},
		{name: "unsupported class", data: `{"schemaVersion":1,"runId":"` + runID + `","class":"unsupported","cutoffAt":"2026-08-05T01:00:00Z","affectedCount":0,"completedAt":"2026-08-05T02:00:00Z"}`},
		{name: "noncanonical run ID", data: `{"schemaVersion":1,"runId":"123E4567-E89B-42D3-A456-426614174021","class":"raw-inventory-evidence","cutoffAt":"2026-08-05T01:00:00Z","affectedCount":0,"completedAt":"2026-08-05T02:00:00Z"}`},
		{name: "non UTC completion", data: `{"schemaVersion":1,"runId":"` + runID + `","class":"raw-inventory-evidence","cutoffAt":"2026-08-05T01:00:00Z","affectedCount":0,"completedAt":"2026-08-05T03:00:00+01:00"}`},
		{name: "negative affected count", data: `{"schemaVersion":1,"runId":"` + runID + `","class":"raw-inventory-evidence","cutoffAt":"2026-08-05T01:00:00Z","affectedCount":-1,"completedAt":"2026-08-05T02:00:00Z"}`},
		{name: "cutoff after completion", data: `{"schemaVersion":1,"runId":"` + runID + `","class":"raw-inventory-evidence","cutoffAt":"2026-08-05T03:00:00Z","affectedCount":0,"completedAt":"2026-08-05T02:00:00Z"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO audit_events (event_type, occurred_at, data)
				VALUES ('retention.maintenance.completed', $1, $2::jsonb)`, completedAt, test.data); err == nil {
				t.Fatal("database accepted invalid retention maintenance audit data")
			}
		})
	}
}
