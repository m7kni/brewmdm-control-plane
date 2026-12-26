package audit_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMProfileAuditRejectsCrossAuthorityAndInvalidFacts(t *testing.T) {
	actor, assignment := uuid.NewString(), uuid.NewString()
	now := time.Now().UTC()
	if _, err := audit.NewMDMProfileIntentEvent(audit.MDMProfileGenerationRetired, actor, assignment, 1, "imperative", now); err == nil {
		t.Fatal("user attributed system retirement")
	}
	if _, err := audit.NewMDMProfileReconciliationEvent(audit.Server(), audit.MDMProfileIntentSaved, assignment, 1, "imperative", now); err == nil {
		t.Fatal("system attributed user intent")
	}
	if _, err := audit.NewMDMProfileReconciliationEvent(nil, audit.MDMProfileGenerationRetired, assignment, 1, "imperative", now); err == nil {
		t.Fatal("nil server marker accepted")
	}
	for _, bad := range []struct {
		actor, assignment string
		generation        int64
		route             string
		at                time.Time
	}{
		{"", assignment, 1, "imperative", now},
		{actor, uuid.Nil.String(), 1, "imperative", now},
		{actor, assignment, 0, "imperative", now},
		{actor, assignment, 1, "unknown", now},
		{actor, assignment, 1, "imperative", time.Time{}},
	} {
		if _, err := audit.NewMDMProfileIntentEvent(audit.MDMProfileIntentSaved, bad.actor, bad.assignment, bad.generation, bad.route, bad.at); err == nil {
			t.Fatalf("invalid fact accepted: %+v", bad)
		}
	}
}

func TestMDMProfileAuditPublishesClosedFactsAndRejectsDatabaseBypasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	directory := os.DirFS("../../db/schema")
	names, err := fs.Glob(directory, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		content, err := fs.ReadFile(directory, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	actor, assignment := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	events := []audit.FoundationEventName{audit.MDMProfileIntentSaved, audit.MDMProfileRouteSelected, audit.MDMProfilePPPCSaved, audit.MDMProfileFileVaultSaved, audit.MDMProfileRouteReselected, audit.MDMProfileGenerationRetired, audit.MDMProfileDeclarativeRemoval}
	for i, event := range events {
		var entry audit.Entry
		if i < 4 {
			entry, err = audit.NewMDMProfileIntentEvent(event, actor, assignment, 2, "declarative", now)
		} else {
			entry, err = audit.NewMDMProfileReconciliationEvent(audit.Server(), event, assignment, 2, "declarative", now)
		}
		if err != nil {
			t.Fatal(err)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var correct bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT event.subject_id=$2 AND event.actor_device_id IS NULL
AND CASE WHEN $3 THEN event.actor_user_id=$4::uuid ELSE event.actor_user_id IS NULL END
AND event.data='{"schemaVersion":1,"generation":2,"route":"declarative"}'::jsonb
AND event.occurred_at=$5 AND outbox.created_at=$5 AND outbox.available_at=$5
AND outbox.payload=jsonb_build_object('auditEventId',event.id::text)
FROM audit_events event JOIN outbox_events outbox ON outbox.payload->>'auditEventId'=event.id::text
WHERE event.event_type=$1 AND outbox.topic='audit.event-recorded'`, string(event), assignment, i < 4, actor, now).Scan(&correct); err != nil {
			t.Fatal(err)
		}
		if !correct {
			t.Fatalf("wrong attribution/data/outbox for %s", event)
		}
	}
	for _, bad := range []struct {
		event          string
		actor, subject any
		data           string
	}{
		{"mdm.profile.intent-saved", nil, assignment, `{"schemaVersion":1,"generation":1,"route":"imperative"}`},
		{"mdm.profile.generation-retired", actor, assignment, `{"schemaVersion":1,"generation":1,"route":"imperative"}`},
		{"mdm.profile.intent-saved", actor, nil, `{"schemaVersion":1,"generation":1,"route":"imperative"}`},
		{"mdm.profile.intent-saved", actor, assignment, `{}`},
		{"mdm.profile.intent-saved", actor, assignment, `{"schemaVersion":1,"generation":null,"route":"imperative"}`},
		{"mdm.profile.intent-saved", actor, assignment, `{"schemaVersion":1,"generation":1,"route":"imperative","profileBytes":"forbidden"}`},
		{"mdm.profile.intent-saved", actor, assignment, `{"schemaVersion":1,"generation":9223372036854775808,"route":"imperative"}`},
		{"mdm.profile.unknown", actor, assignment, `{"schemaVersion":1,"generation":1,"route":"imperative"}`},
	} {
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES($1,$2,$3,$4,clock_timestamp())`, bad.event, bad.actor, bad.subject, bad.data)
		var constraint *pgconn.PgError
		want := "23514"
		if bad.event == "mdm.profile.unknown" {
			want = "23503" // audit_event_types has no row for it.
		}
		if !errors.As(err, &constraint) || constraint.Code != want {
			t.Fatalf("invalid audit row did not fail with %s: %+v error=%v", want, bad, err)
		}
	}
}
