package report

import (
	"context"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestReportScheduleSchemaClosesVocabularyAndRetainsIdentityReferences(t *testing.T) {
	t.Parallel()
	harness := startReportScheduleSchema(t)
	ctx := context.Background()

	createdAt := time.Date(2026, time.August, 7, 12, 0, 0, 0, time.UTC)
	creatorID := uuid.New()
	identityID := uuid.New()
	scheduleID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		WITH person AS (INSERT INTO users(id,created_at) VALUES ($1,$2) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, creatorID, createdAt); err != nil {
		t.Fatalf("seed schedule creator: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO user_email_identities (
			id, user_id, blind_index_version, blind_index, nonce, ciphertext, tag, created_at
		) VALUES ($1, $2, 1, $3, $4, $5, $6, $7)`,
		identityID, creatorID, make([]byte, 32), make([]byte, 12), []byte("encrypted"), make([]byte, 16), createdAt); err != nil {
		t.Fatalf("seed encrypted recipient identity: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO report_schedules (
			id, created_by_user_id, cadence_seconds, window_seconds, next_due_at, created_at, updated_at
		) VALUES ($1, $2, 3600, 86400, $3, $4, $4)`, scheduleID, creatorID, createdAt.Add(time.Hour), createdAt); err != nil {
		t.Fatalf("insert report schedule: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO report_schedule_types (schedule_id, report_type)
		VALUES ($1, 'compliance-posture')`, scheduleID); err != nil {
		t.Fatalf("insert report type: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO report_schedule_recipients (schedule_id, email_identity_id)
		VALUES ($1, $2)`, scheduleID, identityID); err != nil {
		t.Fatalf("insert encrypted recipient reference: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO report_schedule_mutation_receipts (
			idempotency_digest, request_fingerprint, schedule_id, actor_user_id, action, recorded_at
		) VALUES ($1, $2, $3, $4, 'create', $5)`,
		make([]byte, 32), append(make([]byte, 31), 1), scheduleID, creatorID, createdAt); err != nil {
		t.Fatalf("insert report schedule mutation receipt: %v", err)
	}

	for _, test := range []struct {
		name  string
		query string
		args  []any
	}{
		{
			name: "non-positive cadence",
			query: `INSERT INTO report_schedules (
				id, created_by_user_id, cadence_seconds, window_seconds, next_due_at, created_at, updated_at
			) VALUES ($1, $2, 0, 1, $3, $3, $3)`,
			args: []any{uuid.New(), creatorID, createdAt},
		},
		{
			name:  "unknown report type",
			query: "INSERT INTO report_schedule_types (schedule_id, report_type) VALUES ($1, 'unsupported')",
			args:  []any{scheduleID},
		},
		{
			name:  "unknown email identity",
			query: "INSERT INTO report_schedule_recipients (schedule_id, email_identity_id) VALUES ($1, $2)",
			args:  []any{scheduleID, uuid.New()},
		},
		{
			name: "short receipt digest",
			query: `INSERT INTO report_schedule_mutation_receipts (
				idempotency_digest, request_fingerprint, schedule_id, actor_user_id, action, recorded_at
			) VALUES ($1, $2, $3, $4, 'update', $5)`,
			args: []any{make([]byte, 31), make([]byte, 32), scheduleID, creatorID, createdAt},
		},
		{
			name: "unknown receipt action",
			query: `INSERT INTO report_schedule_mutation_receipts (
				idempotency_digest, request_fingerprint, schedule_id, actor_user_id, action, recorded_at
			) VALUES ($1, $2, $3, $4, 'replace', $5)`,
			args: []any{append(make([]byte, 31), 2), make([]byte, 32), scheduleID, creatorID, createdAt},
		},
		{
			name: "deletion before creation",
			query: `INSERT INTO report_schedules (
				id, created_by_user_id, cadence_seconds, window_seconds, next_due_at, created_at, updated_at, deleted_at
			) VALUES ($1, $2, 1, 1, $3, $3, $3, $4)`,
			args: []any{uuid.New(), creatorID, createdAt, createdAt.Add(-time.Nanosecond)},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, test.query, test.args...); err == nil {
				t.Fatal("database accepted invalid report schedule data")
			}
		})
	}
}

// startReportScheduleSchema runs on the complete schema: report contacts are the verified OIDC
// contacts of #1667, whose fragment also changes users, SCIM and audit
// relations that a narrow fragment set lacks.
func startReportScheduleSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("build report schedule schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
