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

// The package catalogue assignment step (#1132 AC4) is migration 152, applied
// to the exact schema its predecessor produced. Renumbering the step at
// landing updates these two constants with it.
const (
	packageCatalogueAssignmentMigrationID         = "152"
	packageCatalogueAssignmentSnapshotPredecessor = "7095274742c7e5a8c2e9aa14728c98f16c657d963d9480644ad6a3721d28c54c"
	packageCatalogueAssignmentMigrationMarker     = "ADD CONSTRAINT audit_events_mdm_package_catalogue_assignment_check"
)

// The step adds the assignment and delivery attempt tables, restates the
// three shared audit_events checks with one new clause each, and adds the
// closed assignment audit check. An upgrade equals a fresh install, every
// predecessor clause survives unchanged, and the new rows are guarded.
func TestMDMPackageCatalogueAssignmentMigrationCarriesEveryAuditClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == packageCatalogueAssignmentMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", packageCatalogueAssignmentMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != packageCatalogueAssignmentSnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, packageCatalogueAssignmentSnapshotPredecessor)
	}
	for i, step := range current.Steps {
		// Migration 162 (agent credential delegation, #1603) restates this check once
		// to name the credential; every other step must still not carry it.
		if carries := bytes.Contains(step.SQL, []byte(packageCatalogueAssignmentMigrationMarker)); carries != (i == index || step.ID == "162") {
			t.Fatalf("migration %s: carries the assignment audit check = %t, want %t", step.ID, carries, i == index || step.ID == "162")
		}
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
			if err := migration.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = $1`, name).Scan(&definition); err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			out[name] = definition
		}
		return out
	}
	before := definitions()

	actor, item, session, assignment := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insertAudit := func(event, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, event, actor, item, data)
		return err
	}
	common := fmt.Sprintf(`"schemaVersion":1,"itemId":%q,"sessionId":%q,"assignmentId":%q`, item, session, assignment)
	revision := uuid.New()
	valid := map[string]string{
		"fixed":     `{` + common + fmt.Sprintf(`,"targetKind":"enrolment","targetId":%q,"versionPolicy":"fixed","revisionId":%q}`, uuid.New(), revision),
		"follow":    `{` + common + fmt.Sprintf(`,"targetKind":"group","targetId":%q,"versionPolicy":"follow-approved"}`, uuid.New()),
		"withdrawn": `{` + common + `}`,
	}
	events := map[string]string{"fixed": "mdm.package-catalogue.assignment-set", "follow": "mdm.package-catalogue.assignment-set", "withdrawn": "mdm.package-catalogue.assignment-withdrawn"}
	wantCheck := func(t *testing.T, err error, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || (constraint != "" && pgErr.ConstraintName != constraint) {
			t.Fatalf("insert = %v; want CHECK violation %s", err, constraint)
		}
	}
	// The predecessor knows neither the events nor the tables.
	for name, data := range valid {
		wantCheck(t, insertAudit(events[name], data), "")
	}
	var tables int
	if err := migration.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relname IN ('mdm_package_catalogue_assignments','mdm_package_catalogue_delivery_attempts')`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("predecessor tables = %d %v", tables, err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	after := definitions()
	for _, name := range restated {
		lines := strings.Split(after[name], "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
			return strings.Contains(line, "'mdm.package-catalogue.assignment-set'::text")
		})
		if removed := len(lines) - len(kept); removed != 1 {
			t.Fatalf("%s carries the assignment clause on %d lines, want 1", name, removed)
		}
		if carried := strings.Join(kept, "\n"); carried != before[name] {
			t.Fatalf("%s does not carry every predecessor clause unchanged:\nbefore: %.400s\nafter:  %.400s", name, before[name], carried)
		}
	}
	for name, data := range valid {
		if err := insertAudit(events[name], data); err != nil {
			t.Fatalf("valid %s audit refused: %v", name, err)
		}
	}
	const check = "audit_events_mdm_package_catalogue_assignment_check"
	for _, test := range []struct{ name, event, data string }{
		{"null fact", events["fixed"], `null`},
		{"unknown key", events["follow"], strings.TrimSuffix(valid["follow"], "}") + `,"packageUrl":"https://example.test/p.pkg"}`},
		{"item is not the subject", events["withdrawn"], strings.Replace(valid["withdrawn"], item.String(), uuid.NewString(), 1)},
		{"fixed without revision", events["fixed"], strings.Replace(valid["fixed"], fmt.Sprintf(`,"revisionId":%q`, revision), "", 1)},
		{"follow with revision", events["follow"], strings.TrimSuffix(valid["follow"], "}") + fmt.Sprintf(`,"revisionId":%q}`, revision)},
		{"unknown target kind", events["follow"], strings.Replace(valid["follow"], `"group"`, `"device"`, 1)},
		{"unknown policy", events["follow"], strings.Replace(valid["follow"], `"follow-approved"`, `"latest"`, 1)},
		{"missing assignment", events["withdrawn"], strings.Replace(valid["withdrawn"], fmt.Sprintf(`,"assignmentId":%q`, assignment), "", 1)},
		{"withdrawal with target", events["withdrawn"], strings.TrimSuffix(valid["withdrawn"], "}") + fmt.Sprintf(`,"targetId":%q}`, uuid.New())},
	} {
		t.Run(test.name, func(t *testing.T) { wantCheck(t, insertAudit(test.event, test.data), check) })
	}
}
