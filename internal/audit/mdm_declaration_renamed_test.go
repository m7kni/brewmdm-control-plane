package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestMDMDeclarationRenamedAuditConstructor(t *testing.T) {
	actor, declaration := uuid.New(), uuid.New()
	at := time.Date(2026, time.October, 30, 9, 0, 0, 0, time.UTC)
	for _, cleared := range []bool{false, true} {
		if entry, err := audit.NewMDMDeclarationRenamed(actor, declaration, cleared, at); err != nil || entry == nil {
			t.Fatalf("cleared=%v entry=%v err=%v", cleared, entry, err)
		}
	}
	for label, bad := range map[string]func() (audit.Entry, error){
		"no actor":       func() (audit.Entry, error) { return audit.NewMDMDeclarationRenamed(uuid.Nil, declaration, false, at) },
		"no declaration": func() (audit.Entry, error) { return audit.NewMDMDeclarationRenamed(actor, uuid.Nil, false, at) },
		"no time": func() (audit.Entry, error) {
			return audit.NewMDMDeclarationRenamed(actor, declaration, false, time.Time{})
		},
		"local time": func() (audit.Entry, error) {
			return audit.NewMDMDeclarationRenamed(actor, declaration, false, at.In(time.FixedZone("x", 3600)))
		},
	} {
		if _, err := bad(); err == nil {
			t.Fatalf("%s accepted", label)
		}
	}
}

// The event names the declaration and whether a name was set or cleared. The
// name itself is never part of it, and the database refuses any other shape.
func TestMDMDeclarationRenamedAuditAdmissionIsClosedAndValueFree(t *testing.T) {
	t.Parallel()
	harness := startPreauthorizedAuditSchema(t)
	ctx := context.Background()
	actor, declaration := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, time.October, 30, 9, 0, 0, 0, time.UTC)
	appender := audit.NewPostgresAppender()
	for _, cleared := range []bool{false, true} {
		entry, err := audit.NewMDMDeclarationRenamed(actor, declaration, cleared, at)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = appender.Append(ctx, tx, entry); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT data::text FROM audit_events WHERE event_type = 'mdm.declaration.renamed' AND actor_user_id = $1 AND subject_id = $2 AND actor_device_id IS NULL ORDER BY data->>'mutation' DESC`, actor, declaration)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var stored []string
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, data)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored = %v, want two events", stored)
	}
	for index, want := range []string{`{"mutation": "set", "schemaVersion": 1}`, `{"mutation": "cleared", "schemaVersion": 1}`} {
		var got, expected map[string]any
		if json.Unmarshal([]byte(stored[index]), &got) != nil || json.Unmarshal([]byte(want), &expected) != nil || len(got) != len(expected) || got["mutation"] != expected["mutation"] || got["schemaVersion"] != expected["schemaVersion"] {
			t.Fatalf("event %d data = %s, want %s", index, stored[index], want)
		}
	}

	device := uuid.New()
	for _, item := range []struct {
		name, data string
		actor      any
		subject    any
		device     any
	}{
		{"no subject", `{"schemaVersion":1,"mutation":"set"}`, actor, nil, nil},
		{"zero subject", `{"schemaVersion":1,"mutation":"set"}`, actor, uuid.Nil, nil},
		{"no actor", `{"schemaVersion":1,"mutation":"set"}`, nil, declaration, nil},
		{"device actor", `{"schemaVersion":1,"mutation":"set"}`, actor, declaration, device},
		{"carries the name", `{"schemaVersion":1,"mutation":"set","displayName":"Front desk Macs"}`, actor, declaration, nil},
		{"carries the previous name", `{"schemaVersion":1,"mutation":"set","previousName":"x"}`, actor, declaration, nil},
		{"missing mutation", `{"schemaVersion":1}`, actor, declaration, nil},
		{"unknown mutation", `{"schemaVersion":1,"mutation":"renamed"}`, actor, declaration, nil},
		{"numeric mutation", `{"schemaVersion":1,"mutation":1}`, actor, declaration, nil},
		{"schema version", `{"schemaVersion":2,"mutation":"set"}`, actor, declaration, nil},
		{"empty", `{}`, actor, declaration, nil},
	} {
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, actor_device_id, subject_id, data, occurred_at) VALUES ('mdm.declaration.renamed', $1, $2, $3, $4::jsonb, clock_timestamp())`, item.actor, item.device, item.subject, item.data)
		var constraint *pgconn.PgError
		if !errors.As(err, &constraint) || constraint.Code != "23514" {
			t.Fatalf("%s accepted or failed unexpectedly: %v", item.name, err)
		}
	}
	// The wrapped prior constraints still bind the older vocabulary, and an
	// unknown name under the same prefix is still refused.
	_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at) VALUES ('mdm.enrolment.retired', $1, $2, '{"schemaVersion":1}'::jsonb, clock_timestamp())`, actor, uuid.New())
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" {
		t.Fatalf("a malformed older event was accepted: %v", err)
	}
	if _, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, data, occurred_at) VALUES ('mdm.declaration.renamed-twice', $1, '{}'::jsonb, clock_timestamp())`, actor); err == nil {
		t.Fatal("an unknown event type was accepted")
	}
	if !strings.Contains(strings.Join(audit.KnownFoundationEventNames(), "\n"), "mdm.declaration.renamed") {
		t.Fatal("the renamed event is not in the closed vocabulary")
	}
}
