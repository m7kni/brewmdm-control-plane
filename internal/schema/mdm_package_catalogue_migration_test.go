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

// The managed package catalogue step (#1132) is migration 143, applied to the
// exact schema migration 142 produced.
const (
	packageCatalogueMigrationID         = "143"
	packageCatalogueSnapshotPredecessor = "6d3936048ecbdedde7e5dc4dc7e8ecd44bccc336ea0e89e580f366dc5ecdafe8"
	packageCatalogueMigrationMarker     = "ADD CONSTRAINT audit_events_mdm_package_catalogue_check"
)

// The step restates the three shared audit_events checks with one new clause
// each, creates the catalogue tables, and adds the closed catalogue audit
// check. An upgrade must equal a fresh install, and every predecessor clause
// must survive the restatement unchanged.
func TestMDMPackageCatalogueMigrationCarriesEveryAuditClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == packageCatalogueMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", packageCatalogueMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != packageCatalogueSnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, packageCatalogueSnapshotPredecessor)
	}
	for i, step := range current.Steps {
		// Migrations 162 (agent credential delegation), 163 (revision sources),
		// 243 (catalogue item rename) and 291 (definitions item creation)
		// restate this check. No other step besides those and the original
		// catalogue migration may carry it.
		want := i == index || step.ID == "162" || step.ID == "163" || step.ID == "243" || step.ID == "291"
		if carries := bytes.Contains(step.SQL, []byte(packageCatalogueMigrationMarker)); carries != want {
			t.Fatalf("migration %s: carries the package catalogue audit check = %t, want %t", step.ID, carries, want)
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

	actor, item, session := uuid.New(), uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insertAudit := func(event, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, event, actor, item, data)
		return err
	}
	digest := strings.Repeat("ab", 32)
	common := fmt.Sprintf(`"schemaVersion":1,"itemId":%q,"sessionId":%q`, item, session)
	valid := map[string]string{
		"mdm.package-catalogue.item-created":      `{` + common + `,"installerIdentifier":"com.example.tool.pkg","publisherTeamId":"EXAMPLE001","targetBundleIdentifier":"com.example.tool"}`,
		"mdm.package-catalogue.revision-admitted": `{` + common + fmt.Sprintf(`,"revisionId":%q,"revisionNumber":2,"packageSha256":%q,"packageSize":4096}`, uuid.New(), digest),
		"mdm.package-catalogue.revision-refused":  `{` + common + fmt.Sprintf(`,"reason":"integrity","packageSha256":%q}`, digest),
		"mdm.package-catalogue.revision-approved": `{` + common + fmt.Sprintf(`,"revisionId":%q,"packageSha256":%q}`, uuid.New(), digest),
		"mdm.package-catalogue.revision-promoted": `{` + common + fmt.Sprintf(`,"revisionId":%q,"previousRevisionId":%q,"packageSha256":%q}`, uuid.New(), uuid.New(), digest),
	}
	wantCheck := func(t *testing.T, err error, constraint string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || (constraint != "" && pgErr.ConstraintName != constraint) {
			t.Fatalf("insert = %v; want CHECK violation %s", err, constraint)
		}
	}
	// The predecessor does not know the events.
	for event, data := range valid {
		wantCheck(t, insertAudit(event, data), "")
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
			return strings.Contains(line, "'mdm.package-catalogue.item-created'::text")
		})
		if removed := len(lines) - len(kept); removed != 1 {
			t.Fatalf("%s carries the package catalogue clause on %d lines, want 1", name, removed)
		}
		if carried := strings.Join(kept, "\n"); carried != before[name] {
			t.Fatalf("%s does not carry every predecessor clause unchanged:\nbefore: %.400s\nafter:  %.400s", name, before[name], carried)
		}
	}

	for event, data := range valid {
		if err := insertAudit(event, data); err != nil {
			t.Fatalf("valid %s audit refused: %v", event, err)
		}
	}
	withoutDigest := `{` + common + `,"reason":"size"}`
	if err := insertAudit("mdm.package-catalogue.revision-refused", withoutDigest); err != nil {
		t.Fatalf("refusal before a digest exists refused: %v", err)
	}
	const check = "audit_events_mdm_package_catalogue_check"
	for _, test := range []struct{ name, event, data string }{
		{"null fact", "mdm.package-catalogue.item-created", `null`},
		{"array fact", "mdm.package-catalogue.item-created", `["itemId"]`},
		{"unknown key", "mdm.package-catalogue.item-created", strings.TrimSuffix(valid["mdm.package-catalogue.item-created"], "}") + `,"downloadUrl":"https://example.test/p.pkg"}`},
		{"item is not the subject", "mdm.package-catalogue.item-created", strings.Replace(valid["mdm.package-catalogue.item-created"], item.String(), uuid.NewString(), 1)},
		{"missing session", "mdm.package-catalogue.revision-approved", strings.Replace(valid["mdm.package-catalogue.revision-approved"], fmt.Sprintf(`,"sessionId":%q`, session), "", 1)},
		{"lowercase team", "mdm.package-catalogue.item-created", strings.Replace(valid["mdm.package-catalogue.item-created"], "EXAMPLE001", "example001", 1)},
		{"uppercase digest", "mdm.package-catalogue.revision-admitted", strings.Replace(valid["mdm.package-catalogue.revision-admitted"], digest, strings.ToUpper(digest), 1)},
		{"zero revision number", "mdm.package-catalogue.revision-admitted", strings.Replace(valid["mdm.package-catalogue.revision-admitted"], `"revisionNumber":2`, `"revisionNumber":0`, 1)},
		{"string size", "mdm.package-catalogue.revision-admitted", strings.Replace(valid["mdm.package-catalogue.revision-admitted"], `"packageSize":4096`, `"packageSize":"4096"`, 1)},
		{"unknown reason", "mdm.package-catalogue.revision-refused", strings.Replace(valid["mdm.package-catalogue.revision-refused"], `"integrity"`, `"verifier said: bad cert"`, 1)},
		{"approval without digest", "mdm.package-catalogue.revision-approved", strings.Replace(valid["mdm.package-catalogue.revision-approved"], fmt.Sprintf(`,"packageSha256":%q`, digest), "", 1)},
		{"zero previous revision", "mdm.package-catalogue.revision-promoted", strings.Replace(valid["mdm.package-catalogue.revision-promoted"], `"previousRevisionId":"`, `"previousRevisionId":"00000000-0000-0000-0000-000000000000","x":"`, 1)},
	} {
		t.Run(test.name, func(t *testing.T) { wantCheck(t, insertAudit(test.event, test.data), check) })
	}
}
