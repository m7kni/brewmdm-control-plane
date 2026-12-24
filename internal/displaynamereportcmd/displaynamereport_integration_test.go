package displaynamereportcmd

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seed stores one declaration with the given display name through the
// migration owner.
func seed(ctx context.Context, t *testing.T, harness *testdb.Harness, identifier, name string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, display_name) VALUES ($1, 'activation', 'com.apple.activation.simple', $2, $3)`, id, identifier, name); err != nil {
		t.Fatalf("seed %s: %v", identifier, err)
	}
	return id
}

func TestRunListsStoredNamesTheRuleNowRefusesWithoutPrintingThemOrRewritingThem(t *testing.T) {
	harness := startDisplayNameReportSchema(t)
	ctx := context.Background()
	// Dropping the constraint that refuses invisible characters is the state of a
	// database whose names were stored before that constraint existed.
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_display_name_invisible_check`); err != nil {
		t.Fatal(err)
	}
	// "secret" is text that must never reach the report.
	sep := seed(ctx, t, harness, "com.example.report.a-sep", "secret\u2028name")
	zero := seed(ctx, t, harness, "com.example.report.b-zero", "secret\u200bname")
	mark := seed(ctx, t, harness, "com.example.report.c-mark", "secret\u200ename")
	bom := seed(ctx, t, harness, "com.example.report.d-bom", "\ufeffsecret")
	seed(ctx, t, harness, "com.example.report.e-clean", "Front desk Macs")
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier) VALUES (gen_random_uuid(), 'activation', 'com.apple.activation.simple', 'com.example.report.f-unnamed')`); err != nil {
		t.Fatal(err)
	}
	before := stored(ctx, t, harness)

	var out bytes.Buffer
	if err := Run(ctx, harness.ApplicationPool(), &out); err != nil {
		t.Fatalf("Run() error = %v, want nil when there are findings", err)
	}
	want := fmt.Sprintf("refused declaration=%s identifier=%q reason=%q\n", sep, "com.example.report.a-sep", "line or paragraph separator") +
		fmt.Sprintf("refused declaration=%s identifier=%q reason=%q\n", zero, "com.example.report.b-zero", "zero-width character") +
		fmt.Sprintf("refused declaration=%s identifier=%q reason=%q\n", mark, "com.example.report.c-mark", "direction mark") +
		fmt.Sprintf("refused declaration=%s identifier=%q reason=%q\n", bom, "com.example.report.d-bom", "byte order mark")
	if out.String() != want {
		t.Fatalf("report =\n%q\nwant\n%q", out.String(), want)
	}
	if strings.Contains(out.String(), "secret") {
		t.Fatalf("report leaked a display name: %q", out.String())
	}
	if after := stored(ctx, t, harness); after != before {
		t.Fatalf("report changed stored names:\nbefore %q\nafter  %q", before, after)
	}
}

func TestRunPrintsNothingAndSucceedsWithoutFindings(t *testing.T) {
	harness := startDisplayNameReportSchema(t)
	ctx := context.Background()
	seed(ctx, t, harness, "com.example.report.clean", "Büro")
	var out bytes.Buffer
	if err := Run(ctx, harness.ApplicationPool(), &out); err != nil || out.Len() != 0 {
		t.Fatalf("Run() = %q, %v, want empty output and no error", out.String(), err)
	}
}

func TestRunRequiresADatabaseAndAnOutput(t *testing.T) {
	if err := Run(context.Background(), nil, &bytes.Buffer{}); err == nil {
		t.Fatal("Run() without a database error = nil")
	}
}

func stored(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	var value string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT coalesce(string_agg(identifier || '=' || coalesce(display_name, '<null>'), '|' ORDER BY identifier), '') FROM mdm_declarations`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func startDisplayNameReportSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
