package devauth_test

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/devauth"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type auditAppenderFunc func(context.Context, audit.Transaction, audit.Entry) error

func (fn auditAppenderFunc) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	return fn(ctx, tx, entry)
}

func TestNewPostgresAuditorAcceptsBoundDependencies(t *testing.T) {
	t.Parallel()

	appender := auditAppenderFunc(func(context.Context, audit.Transaction, audit.Entry) error { return nil })
	got, err := devauth.NewPostgresAuditor(new(pgxpool.Pool), appender, "11111111-1111-4111-8111-111111111111")
	if err != nil || got == nil {
		t.Fatalf("NewPostgresAuditor() auditor=%v error=%v", got, err)
	}
}

func TestPostgresAuditorPropagatesAppenderError(t *testing.T) {
	harness := testdb.Start(t)
	want := errors.New("append failed")
	appender := auditAppenderFunc(func(context.Context, audit.Transaction, audit.Entry) error { return want })
	auditor, err := devauth.NewPostgresAuditor(harness.ApplicationPool(), appender, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("NewPostgresAuditor() error = %v", err)
	}
	if err := auditor.DevAuthUsed(context.Background(), devauth.UseEvent{Outcome: devauth.OutcomeAccepted}); !errors.Is(err, want) {
		t.Fatalf("DevAuthUsed() error = %v, want appender error", err)
	}
}

func TestNewPostgresAuditorRejectsInvalidDependencies(t *testing.T) {
	t.Parallel()

	validAppender := auditAppenderFunc(func(context.Context, audit.Transaction, audit.Entry) error { return nil })
	var typedNilAppender *audit.PostgresAppender
	var typedNilFunction auditAppenderFunc
	tests := []struct {
		name     string
		pool     *pgxpool.Pool
		appender audit.Appender
		ownerID  string
	}{
		{name: "nil pool", appender: validAppender, ownerID: "11111111-1111-4111-8111-111111111111"},
		{name: "nil appender", pool: new(pgxpool.Pool), ownerID: "11111111-1111-4111-8111-111111111111"},
		{name: "typed nil appender", pool: new(pgxpool.Pool), appender: typedNilAppender, ownerID: "11111111-1111-4111-8111-111111111111"},
		{name: "typed nil function appender", pool: new(pgxpool.Pool), appender: typedNilFunction, ownerID: "11111111-1111-4111-8111-111111111111"},
		{name: "noncanonical owner", pool: new(pgxpool.Pool), appender: validAppender, ownerID: "11111111-1111-4111-8111-11111111111A"},
		{name: "nil owner", pool: new(pgxpool.Pool), appender: validAppender, ownerID: "00000000-0000-0000-0000-000000000000"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got, err := devauth.NewPostgresAuditor(test.pool, test.appender, test.ownerID); err == nil || got != nil {
				t.Fatalf("NewPostgresAuditor() auditor=%v error=%v, want refusal", got, err)
			}
		})
	}
}

func TestPostgresAuditorPersistsOnlyBoundAcceptedAndRefusedFacts(t *testing.T) {
	harness := startDevelopmentAuditSchema(t)
	ctx := context.Background()
	var ownerID string
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments (user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id`).Scan(&ownerID); err != nil {
		t.Fatalf("create Owner: %v", err)
	}
	auditor, err := devauth.NewPostgresAuditor(harness.ApplicationPool(), audit.NewPostgresAppender(), ownerID)
	if err != nil {
		t.Fatalf("NewPostgresAuditor() error = %v", err)
	}
	for _, outcome := range []devauth.Outcome{devauth.OutcomeAccepted, devauth.OutcomeRefused} {
		if err := auditor.DevAuthUsed(ctx, devauth.UseEvent{Outcome: outcome}); err != nil {
			t.Fatalf("DevAuthUsed(%q) error = %v", outcome, err)
		}
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT audit_event.subject_id::text, audit_event.actor_user_id::text, audit_event.data::text,
COALESCE(outbox_event.topic, ''), (outbox_event.payload = jsonb_build_object('auditEventId', audit_event.id::text)) IS TRUE
FROM audit_events AS audit_event
LEFT JOIN outbox_events AS outbox_event ON outbox_event.payload->>'auditEventId' = audit_event.id::text
WHERE audit_event.event_type = 'development.authentication.used'
ORDER BY audit_event.data->>'outcome'`)
	if err != nil {
		t.Fatalf("read development authentication effects: %v", err)
	}
	defer rows.Close()
	var gotOutcomes []string
	for rows.Next() {
		var subjectID, data, topic string
		var actorID *string
		var closedOutbox bool
		if err := rows.Scan(&subjectID, &actorID, &data, &topic, &closedOutbox); err != nil {
			t.Fatalf("scan development authentication effect: %v", err)
		}
		if subjectID != ownerID || actorID != nil || topic != "audit.event-recorded" || !closedOutbox {
			t.Fatalf("effect subject=%q actor=%v topic=%q closedOutbox=%t", subjectID, actorID, topic, closedOutbox)
		}
		gotOutcomes = append(gotOutcomes, data)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate development authentication effects: %v", err)
	}
	wantOutcomes := []string{`{"outcome": "accepted"}`, `{"outcome": "refused"}`}
	if !reflect.DeepEqual(gotOutcomes, wantOutcomes) {
		t.Fatalf("audit data = %#v, want %#v", gotOutcomes, wantOutcomes)
	}
}

func TestPostgresAuditorRejectsUnknownOutcomeBeforeAppend(t *testing.T) {
	harness := testdb.Start(t)
	appendCalls := 0
	appender := auditAppenderFunc(func(context.Context, audit.Transaction, audit.Entry) error {
		appendCalls++
		return nil
	})
	auditor, err := devauth.NewPostgresAuditor(harness.ApplicationPool(), appender, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("NewPostgresAuditor() error = %v", err)
	}
	if err := auditor.DevAuthUsed(context.Background(), devauth.UseEvent{Outcome: "unknown"}); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("DevAuthUsed() error = %v, want unavailable", err)
	}
	if appendCalls != 0 {
		t.Fatalf("appender calls = %d, want zero for unknown outcome", appendCalls)
	}
}

func TestPostgresAuditorPropagatesDatabaseContextError(t *testing.T) {
	harness := testdb.Start(t)
	appendCalls := 0
	appender := auditAppenderFunc(func(context.Context, audit.Transaction, audit.Entry) error {
		appendCalls++
		return nil
	})
	auditor, err := devauth.NewPostgresAuditor(harness.ApplicationPool(), appender, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("NewPostgresAuditor() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := auditor.DevAuthUsed(ctx, devauth.UseEvent{Outcome: devauth.OutcomeRefused}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DevAuthUsed() error = %v, want context cancellation", err)
	}
	if appendCalls != 0 {
		t.Fatalf("appender calls = %d, want zero when transaction acquisition fails", appendCalls)
	}
}

func startDevelopmentAuditSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned names only
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
