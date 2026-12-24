package schema_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The device details step (#1576), applied to the exact schema its predecessor
// produced. Renumbering the step at landing updates these two constants.
const (
	deviceDetailsMigrationID         = "174"
	deviceDetailsSnapshotPredecessor = "a2e4648b1d60a26415cddab83b79c2f37d0ac22123da5914dd13a17e041a5caf"
)

// An upgrade equals a fresh install, every predecessor audit clause survives
// unchanged, the notes already stored become a targeting source, and the new
// audit fact is closed.
func TestDeviceDetailsMigrationCarriesEveryAuditClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == deviceDetailsMigrationID })
	if index < 0 || current.Steps[index].FromDigest != deviceDetailsSnapshotPredecessor {
		t.Fatalf("migration %s is missing or starts elsewhere", deviceDetailsMigrationID)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()
	restated := []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"}
	definitions := func() map[string]string {
		t.Helper()
		out := make(map[string]string, len(restated))
		for _, name := range restated {
			var definition string
			if err := migration.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='public.audit_events'::regclass AND conname=$1`, name).Scan(&definition); err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			out[name] = definition
		}
		return out
	}
	before := definitions()
	actor, device, entry := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{actor}},
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at) VALUES($1,'Details Mac','test','active',$2,1,clock_timestamp())`, []any{device, actor}},
		{`WITH added AS (INSERT INTO device_operator_note_entries(id,device_id,created_by_user_id,created_at,current_revision_number) VALUES($1,$2,$3,clock_timestamp(),1) RETURNING id)
INSERT INTO device_operator_note_revisions(id,entry_id,revision_number,action,body,acted_by_user_id,acted_at) SELECT gen_random_uuid(),id,1,'create','kept note',$3,clock_timestamp() FROM added`, []any{entry, device, actor}},
	} {
		if _, err := migration.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('device.details.changed',$1,$2,clock_timestamp(),$3::jsonb)`, actor, device, data)
		return err
	}
	refused := func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "23514"
	}
	console := `{"schemaVersion":1,"source":"console","fields":["assetTag"]}`
	imported := fmt.Sprintf(`{"schemaVersion":1,"source":"import","importId":%q,"fields":["custodian","notes"]}`, uuid.New())
	if err := insert(console); !refused(err) {
		t.Fatalf("predecessor accepted the fact: %v", err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	after := definitions()
	for _, name := range restated {
		lines := strings.Split(after[name], "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool { return strings.Contains(line, "'device.details.changed'::text") })
		if len(lines)-len(kept) != 1 || strings.Join(kept, "\n") != before[name] {
			t.Fatalf("%s does not carry every predecessor clause unchanged", name)
		}
	}
	for _, data := range []string{console, imported} {
		if err := insert(data); err != nil {
			t.Fatalf("valid fact refused: %v", err)
		}
	}
	for name, data := range map[string]string{
		"null":                     `null`,
		"a value":                  `{"schemaVersion":1,"source":"console","fields":["assetTag"],"assetTag":"A-1"}`,
		"no fields":                `{"schemaVersion":1,"source":"console","fields":[]}`,
		"an unknown field":         `{"schemaVersion":1,"source":"console","fields":["owner"]}`,
		"an import with no id":     `{"schemaVersion":1,"source":"import","fields":["notes"]}`,
		"a console edit with one":  strings.Replace(imported, "import", "console", 1),
		"an unknown source":        strings.Replace(console, "console", "agent", 1),
		"fields that are not list": `{"schemaVersion":1,"source":"console","fields":"notes"}`,
	} {
		if err := insert(data); !refused(err) {
			t.Errorf("%s: insert = %v, want a CHECK violation", name, err)
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_details(device_id,department,updated_by_user_id,updated_at) VALUES($1,'Finance',$2,clock_timestamp())`, device, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Exec(ctx, `UPDATE device_operator_note_revisions SET body='moved' WHERE entry_id=$1`, entry); err != nil {
		t.Fatal(err)
	}
	var moved []string
	if err := migration.QueryRow(ctx, `SELECT array_agg(source_name||':'||operation ORDER BY id) FROM mdm_cohort_source_movements WHERE source_name IN ('device_details','device_operator_note_revisions')`).Scan(&moved); err != nil || !slices.Equal(moved, []string{"device_details:INSERT", "device_operator_note_revisions:UPDATE"}) {
		t.Fatalf("recorded movements = %v %v", moved, err)
	}
}
