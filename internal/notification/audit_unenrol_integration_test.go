package notification

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The retirement audit row's subject is the retirement receipt. The event must
// name the enrolment that was retired, which only the row's data carries.
func TestUnenrolEventNamesTheRetiredEnrolmentNotTheReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	pool := harness.ApplicationPool()
	owner, sink := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, []any{sink, owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'endpoint.unenrolled',$3,clock_timestamp())`, []any{uuid.New(), sink, owner}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	receipt, enrolment := uuid.New(), uuid.New()
	// The retirement happened well before the bridge publishes it.
	now := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	entry, err := audit.NewMDMEnrolmentRetired(owner, receipt, audit.MDMEnrolmentRetirementData{SchemaVersion: 1, TargetEnrolmentID: enrolment, EnrolmentCount: 1, IdentityCount: 1, LineageCount: 1, IdentityDisposition: "retired-enrolment-denied", RetiredAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatal(err)
	}
	var delivery outbox.Delivery
	if err := pool.QueryRow(ctx, `SELECT id::text,payload->>'auditEventId' FROM outbox_events WHERE topic='audit.event-recorded'`).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
		t.Fatal(err)
	}
	delivery.Topic = outbox.TopicAuditEventRecorded
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Dispatch(ctx, delivery); err != nil {
		t.Fatal(err)
	}
	var kind, id string
	var occurred time.Time
	if err := pool.QueryRow(ctx, `SELECT subject_kind,subject_id::text,occurred_at FROM notification_event_records WHERE event_type='endpoint.unenrolled'`).Scan(&kind, &id, &occurred); err != nil {
		t.Fatal(err)
	}
	if !occurred.Equal(now) {
		t.Fatalf("event record occurred_at = %s, want the audit time %s", occurred, now)
	}
	if kind != "enrolment" || id != enrolment.String() || id == receipt.String() {
		t.Fatalf("subject = %s %s, want enrolment %s (receipt %s)", kind, id, enrolment, receipt)
	}
}

// fullSchemaSource builds the whole current schema, for tests that need an
// audit row exactly as the product writes it.
func fullSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}
