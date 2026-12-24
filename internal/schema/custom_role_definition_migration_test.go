package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestCustomRoleDefinitionMigrationClosesTheAuditFacts(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	const check = "audit_events_custom_role_check"
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return strings.Contains(string(step.SQL), "ADD CONSTRAINT "+check)
	})
	if index < 0 {
		t.Fatal("no migration introduces the closed role-definition facts")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	actor, subject := uuid.New(), uuid.New()
	insert := func(event string, user, role any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at)
VALUES ($1,$2,$3,$4::jsonb,clock_timestamp())`, event, user, role, data)
		return err
	}
	refused := func(err error, name string) {
		t.Helper()
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" || name != "" && violation.ConstraintName != name {
			t.Fatalf("insert = %v; want check violation %s", err, name)
		}
	}
	const created = `{"schemaVersion":1,"revision":1,"added":["access.read","fleet.read"],"removed":[]}`
	refused(insert("access.role.created", actor, subject, created), "")
	const priorEvent = "custom-attribute.definitions.published"
	if err := insert(priorEvent, actor, subject, `{}`); err != nil {
		t.Fatal(err)
	}
	history := func() string {
		t.Helper()
		var row string
		if err := app.QueryRow(ctx, `SELECT to_jsonb(e)::text FROM audit_events AS e WHERE event_type=$1 AND subject_id=$2`, priorEvent, subject).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := history()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) || history() != before {
		t.Fatal("upgrade differs from a fresh schema or rewrote an earlier audit event")
	}
	if err := insert(priorEvent, actor, subject, `{}`); err != nil {
		t.Fatalf("upgrade refused an unchanged older event: %v", err)
	}
	refused(insert(priorEvent, actor, subject, `{"definitionCount":1}`), "audit_events_custom_attribute_definitions_published_check")
	for _, event := range []struct{ name, data string }{
		{"access.role.created", created},
		{"access.role.updated", `{"schemaVersion":1,"revision":2,"added":["audit.read"],"removed":["access.read"]}`},
		{"access.role.retired", `{"schemaVersion":1,"revision":3,"added":[],"removed":[]}`},
	} {
		if err := insert(event.name, actor, subject, event.data); err != nil {
			t.Fatalf("valid %s refused: %v", event.name, err)
		}
		refused(insert(event.name, nil, subject, event.data), check)
		refused(insert(event.name, actor, nil, event.data), check)
	}
	for _, data := range []string{
		`{"schemaVersion":1,"revision":2,"added":["fleet.read","access.read"],"removed":[]}`,
		`{"schemaVersion":1,"revision":2,"added":["fleet.read","fleet.read"],"removed":[]}`,
		`{"schemaVersion":1,"revision":2,"added":["fleet.read"],"removed":["fleet.read"]}`,
		`{"schemaVersion":1,"revision":2,"added":["access.mutate"],"removed":[]}`,
		`{"schemaVersion":1,"revision":2,"added":"fleet.read","removed":[]}`,
		`{"schemaVersion":1,"revision":9223372036854775808,"added":[],"removed":[]}`,
		`{"schemaVersion":1,"revision":2,"added":[],"removed":[],"name":"Synthetic"}`,
	} {
		refused(insert("access.role.updated", actor, subject, data), check)
	}
}
