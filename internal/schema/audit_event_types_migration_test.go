package schema_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Migration 298 lists the audit event names in a table and points audit_events
// at it (#4552). The checks that hold the old list still apply after it.
const auditEventTypesPredecessor = "69835dc0d4ec8c06b24a8dc479250c4ade130e3d5a8f14e677068b76d07c262b"

// auditEventRow is one audit row that every rule of its event accepts.
type auditEventRow struct {
	Actor   *uuid.UUID      `json:"actor"`
	Device  *uuid.UUID      `json:"device"`
	Subject *uuid.UUID      `json:"subject"`
	Data    json.RawMessage `json:"data"`
}

// The rows of testdata/audit_event_rows.json share these identifiers and time.
const (
	auditRowSubject    = "00000001-0000-4000-8000-000000000001"
	auditRowActor      = "00000002-0000-4000-8000-000000000002"
	auditRowDevice     = "00000003-0000-4000-8000-000000000003"
	auditRowConnection = "00000020-0000-4000-8000-000000000020"
	auditRowIdentity   = "00000021-0000-4000-8000-000000000021"
	auditRowAssignment = "00000022-0000-4000-8000-000000000022"
	auditRowTime       = "2026-12-22T10:00:00Z"
)

// auditEventRows returns at least one valid row for each admitted event name.
// An event whose rule has several shapes has a row for each.
func auditEventRows(t *testing.T) map[string][]auditEventRow {
	t.Helper()
	content, err := os.ReadFile("testdata/audit_event_rows.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows map[string][]auditEventRow
	if err := json.Unmarshal(content, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// writeAuditEventRows stores every row as the application role does, with the
// users, sign-in identity and role mapping that the audit triggers look up.
func writeAuditEventRows(ctx context.Context, t *testing.T, h *testdb.Harness, rows map[string][]auditEventRow) {
	t.Helper()
	admin, app := h.AdminPool(), h.ApplicationPool()
	mustExec(ctx, t, admin, `INSERT INTO users(id,role,state,role_source) VALUES($1,'admin','active','local'),($2,'owner','active','local')`, auditRowSubject, auditRowActor)
	identity := testdb.SeedActiveOIDCIdentity(ctx, t, h, uuid.MustParse(auditRowSubject))
	var connection uuid.UUID
	if err := admin.QueryRow(ctx, `SELECT connection_id FROM oidc_identities WHERE id=$1`, identity).Scan(&connection); err != nil {
		t.Fatal(err)
	}
	mustExec(ctx, t, admin, `INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at)
 VALUES($1,'example-admins','admin',$2,now(),now())`, connection, auditRowActor)
	seeded := strings.NewReplacer(auditRowConnection, connection.String(), auditRowIdentity, identity.String())
	write := func(name string) {
		t.Helper()
		for index, row := range rows[name] {
			id := uuid.New()
			if name == "user.role-assigned" {
				id = uuid.MustParse(auditRowAssignment)
			}
			if _, err := app.Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data)
 VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)`, id, name, row.Actor, row.Device, row.Subject, auditRowTime, seeded.Replace(string(row.Data))); err != nil {
				t.Errorf("%s row %d: %v", name, index, err)
			}
		}
	}
	// A first use names the assignment that the user holds now.
	const assigned, firstUse = "user.role-assigned", "oidc.role-first-used"
	write(assigned)
	mustExec(ctx, t, admin, `UPDATE users SET current_role_event_id=$2 WHERE id=$1`, auditRowSubject, auditRowAssignment)
	for _, name := range slices.Sorted(maps.Keys(rows)) {
		if name != assigned {
			write(name)
		}
	}
	if len(rows[assigned]) != 1 || len(rows[firstUse]) != 1 {
		t.Fatal("the fixture needs one role assignment and one first use")
	}
	if t.Failed() {
		t.FailNow()
	}
}

func storedAuditEvents(ctx context.Context, t *testing.T, h *testdb.Harness) string {
	t.Helper()
	var stored string
	if err := h.AdminPool().QueryRow(ctx, `SELECT string_agg(e.xmin::text||to_jsonb(e)::text, E'\n' ORDER BY id) FROM audit_events e`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

func auditEventTypeNames(ctx context.Context, t *testing.T, h *testdb.Harness) []string {
	t.Helper()
	rows, err := h.ApplicationPool().Query(ctx, `SELECT event_type FROM audit_event_types ORDER BY event_type COLLATE "C"`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// auditSchemaAt returns the schema as it was before step id, and its index.
func auditSchemaAt(t *testing.T, current appschema.Source, id string) (appschema.Source, int) {
	t.Helper()
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == id })
	if index < 1 {
		t.Fatalf("migration %s is missing", id)
	}
	return fingerprinttest.SnapshotSource(t, current, index), index
}

// auditSchemaAfter returns the schema that step index produces.
func auditSchemaAfter(t *testing.T, current appschema.Source, index int) appschema.Source {
	t.Helper()
	if index+1 < len(current.Steps) {
		return fingerprinttest.SnapshotSource(t, current, index+1)
	}
	return current
}

// auditSharedChecks repeat every event name. Migration 301 drops them.
var auditSharedChecks = []string{
	"audit_events_event_type_check", "audit_events_check", "audit_events_actor_subject_check", "audit_events_check2",
}

// auditChecks returns the predicate of each CHECK on audit_events.
func auditChecks(ctx context.Context, t *testing.T, h *testdb.Harness) map[string]string {
	t.Helper()
	rows, err := h.MigrationPool().Query(ctx, `SELECT conname,pg_get_expr(conbin,conrelid) FROM pg_constraint
 WHERE conrelid='public.audit_events'::regclass AND contype='c'`)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{}
	var name, predicate string
	if _, err := pgx.ForEachRow(rows, []any{&name, &predicate}, func() error { checks[name] = predicate; return nil }); err != nil {
		t.Fatal(err)
	}
	return checks
}

func TestAuditEventTypesMigration298(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "298")
	if before.HexDigest() != auditEventTypesPredecessor {
		t.Fatalf("migration 298 starts from %s", before.HexDigest())
	}
	target := auditSchemaAfter(t, current, index)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh, freshNames := fingerprinttest.CatalogFingerprint(ctx, t, h), auditEventTypeNames(ctx, t, h)
	h.Reset(t)

	fingerprinttest.Apply(ctx, t, h, before)
	rows := auditEventRows(t)
	names := slices.Sorted(maps.Keys(rows))
	if admitted := auditEventNamesInCheck(ctx, t, h); !slices.Equal(admitted, names) {
		t.Fatalf("the rows cover %d names and the check admits %d", len(names), len(admitted))
	}
	writeAuditEventRows(ctx, t, h, rows)
	stored := storedAuditEvents(ctx, t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if storedAuditEvents(ctx, t, h) != stored {
		t.Error("the upgrade rewrote a stored audit row")
	}
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Error("fresh and upgraded catalogues differ")
	}
	// The fingerprint holds no table data, so compare the names themselves.
	if got := auditEventTypeNames(ctx, t, h); !slices.Equal(got, names) || !slices.Equal(freshNames, names) {
		t.Errorf("upgraded database has %d names, fresh %d, the old check %d", len(got), len(freshNames), len(names))
	}
	var validated bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT convalidated FROM pg_constraint
 WHERE conrelid='audit_events'::regclass AND conname='audit_events_event_type_fkey'`).Scan(&validated); err != nil || !validated {
		t.Errorf("foreign key validated = %t, %v", validated, err)
	}

	// Only a migration changes the list, and a name in use cannot go.
	for action, statement := range map[string]string{
		"insert": `INSERT INTO audit_event_types(event_type) VALUES('example.thing.changed')`,
		"update": `UPDATE audit_event_types SET event_type='example.thing.changed' WHERE event_type='policy.activated'`,
		"delete": `DELETE FROM audit_event_types`,
	} {
		_, err := h.ApplicationPool().Exec(ctx, statement)
		wantCode(t, "application "+action, err, "42501")
	}
	_, err := h.MigrationPool().Exec(ctx, `DELETE FROM audit_event_types WHERE event_type='policy.activated'`)
	wantCode(t, "delete a name in use", err, "23503")
	for _, name := range []string{"", "Example.changed", "example..changed", "example.changed.", "example changed", strings.Repeat("a", 129)} {
		_, err := h.MigrationPool().Exec(ctx, `INSERT INTO audit_event_types(event_type) VALUES($1)`, name)
		wantCode(t, "malformed name "+name, err, "23514")
	}
}

// auditEventNamesInCheck lists the names that audit_events_event_type_check
// admits. The check also holds payload keys and values: an event name has a dot,
// or the check admits it with no data.
func auditEventNamesInCheck(ctx context.Context, t *testing.T, h *testdb.Harness) []string {
	t.Helper()
	var predicate string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT pg_get_expr(conbin,conrelid) FROM pg_constraint
 WHERE conrelid='audit_events'::regclass AND conname='audit_events_event_type_check'`).Scan(&predicate); err != nil {
		t.Fatal(err)
	}
	rows, err := h.MigrationPool().Query(ctx, `SELECT event_type FROM (
 SELECT DISTINCT literal[1] AS event_type,'{}'::jsonb AS data,NULL::uuid AS actor_user_id,NULL::uuid AS actor_device_id,NULL::uuid AS subject_id
 FROM regexp_matches($1::text,'''([a-z0-9.-]+)''','g') AS literal) AS candidate
 WHERE strpos(event_type,'.')>0 OR (`+predicate+`) IS TRUE ORDER BY event_type COLLATE "C"`, predicate)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// An older release may have stored a name that this one does not list. The
// upgrade then stops with every such name in its error, and the transaction
// rolls back, so the predecessor schema and its rows stay as they were.
func TestAuditEventTypesMigrationNamesTheEventsItDoesNotList(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "298")
	target := auditSchemaAfter(t, current, index)
	fingerprinttest.Apply(ctx, t, h, before)
	fingerprint := fingerprinttest.CatalogFingerprint(ctx, t, h)

	// The shared checks are NOT VALID, so they make no claim about older rows.
	shared := auditChecks(ctx, t, h)
	statements := []string{"BEGIN"}
	for _, name := range auditSharedChecks {
		statements = append(statements, "ALTER TABLE audit_events DROP CONSTRAINT "+name)
	}
	statements = append(statements, `INSERT INTO audit_events(event_type,occurred_at) VALUES
 ('foundation.started',now()),('example.thing.retired',now()),('example.thing.retired',now()),('example.thing.changed',now())`)
	for _, name := range auditSharedChecks {
		statements = append(statements, fmt.Sprintf("ALTER TABLE audit_events ADD CONSTRAINT %s CHECK (%s) NOT VALID", name, shared[name]))
	}
	mustExec(ctx, t, h.MigrationPool(), strings.Join(append(statements, "COMMIT"), ";\n"))
	stored := storedAuditEvents(ctx, t, h)

	err := appschema.Apply(ctx, h.MigrationPool(), target)
	var pgErr *pgconn.PgError
	const names = "example.thing.changed, example.thing.retired"
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" || pgErr.ConstraintName != "audit_events_event_type_fkey" ||
		pgErr.Detail != names || !strings.HasSuffix(pgErr.Message, ": "+names) {
		t.Fatalf("upgrade with unlisted names = %v, want 23503 that names %s", err, names)
	}
	assertMigrationState(ctx, t, h, before, index)
	if storedAuditEvents(ctx, t, h) != stored || !bytes.Equal(fingerprint, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Error("the refused upgrade left a change behind")
	}
	mustExec(ctx, t, h.AdminPool(), `DELETE FROM audit_events WHERE event_type LIKE 'example.%'`)
	fingerprinttest.Apply(ctx, t, h, target)
}

// The foreign key blocks audit writes until the upgrade commits, and validating
// it reads the whole table. Both fit budgets far below the defaults, and a
// writer that starts during the upgrade succeeds after it.
func TestAuditEventTypesMigrationHoldsItsLockBriefly(t *testing.T) {
	const stored = 200_000
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "298")
	fingerprinttest.Apply(ctx, t, h, before)
	// Without triggers the rows do not queue for an audit stream.
	mustExec(ctx, t, h.AdminPool(), fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role=replica;
 INSERT INTO audit_events(event_type,occurred_at) SELECT 'foundation.started',now() FROM generate_series(1,%d); COMMIT`, stored))

	target := auditSchemaAfter(t, current, index)
	applied := make(chan error, 1)
	go func() {
		applied <- appschema.ApplyWithBounds(ctx, h.MigrationPool(), target, appschema.Bounds{Lock: 5 * time.Second, Statement: 10 * time.Second, Apply: 20 * time.Second})
	}()
	writes := 0
	for done := false; !done; writes++ {
		select {
		case err := <-applied:
			if err != nil {
				t.Fatalf("upgrade %d stored rows: %v", stored, err)
			}
			done = true
		default:
		}
		mustExec(ctx, t, h.ApplicationPool(), `INSERT INTO audit_events(event_type,occurred_at) VALUES('foundation.started',now())`)
	}
	var kept int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&kept); err != nil || kept != stored+writes {
		t.Fatalf("audit rows = %d, %v; want %d", kept, err, stored+writes)
	}
}
