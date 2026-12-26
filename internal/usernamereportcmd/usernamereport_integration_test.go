package usernamereportcmd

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

func start(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// seedUser stores one user with a display name from the given source through the
// migration owner. The users table has no content rule, so a name stored before
// the actor name rule existed looks exactly like this.
func seedUser(ctx context.Context, t *testing.T, harness *testdb.Harness, source, name string) uuid.UUID {
	t.Helper()
	id, editor := uuid.New(), uuid.New()
	pool := harness.MigrationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active'),($2,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE id WHEN $1 THEN 'operator' ELSE 'owner' END,false FROM person`, id, editor); err != nil {
		t.Fatal(err)
	}
	var by any
	if source == "owner-maintained" {
		by = editor
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET display_name=$2, display_name_source=$3, display_name_updated_at=clock_timestamp(), display_name_updated_by_user_id=$4 WHERE id=$1`, id, name, source, by); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRunListsStoredUserNamesTheRuleNowRefusesWithoutPrintingThemOrRewritingThem(t *testing.T) {
	ctx := context.Background()
	harness := start(t)
	// "secret" is text that must never reach the report.
	sep := seedUser(ctx, t, harness, "scim", "secret\u2028name")
	zero := seedUser(ctx, t, harness, "owner-maintained", "secret\u200bname")
	bidi := seedUser(ctx, t, harness, "scim", "secret\u202ename")
	bom := seedUser(ctx, t, harness, "scim", "\ufeffsecret")
	seedUser(ctx, t, harness, "scim", "Zo\u00eb M\u00fcller")
	if _, err := harness.MigrationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES (gen_random_uuid(),'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`); err != nil {
		t.Fatal(err)
	}
	before := stored(ctx, t, harness)

	var out bytes.Buffer
	if err := Run(ctx, harness.ApplicationPool(), &out); err != nil {
		t.Fatalf("Run() error = %v, want nil when there are findings", err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	want := map[string]string{
		fmt.Sprintf("refused user=%s source=%q reason=%q", sep, "scim", "invisible or bidirectional format character"):              "",
		fmt.Sprintf("refused user=%s source=%q reason=%q", zero, "owner-maintained", "invisible or bidirectional format character"): "",
		fmt.Sprintf("refused user=%s source=%q reason=%q", bidi, "scim", "invisible or bidirectional format character"):             "",
		fmt.Sprintf("refused user=%s source=%q reason=%q", bom, "scim", "invisible or bidirectional format character"):              "",
	}
	if len(lines) != len(want) {
		t.Fatalf("report =\n%q\nwant %d lines", out.String(), len(want))
	}
	for _, line := range lines {
		if _, ok := want[line]; !ok {
			t.Errorf("unexpected report line %q", line)
		}
	}
	for i := 1; i < len(lines); i++ {
		if lines[i-1] > lines[i] {
			t.Errorf("report is not ordered by user id: %q before %q", lines[i-1], lines[i])
		}
	}
	if strings.Contains(out.String(), "secret") {
		t.Fatalf("report leaked a display name: %q", out.String())
	}
	if after := stored(ctx, t, harness); after != before {
		t.Fatalf("report changed stored names:\nbefore %q\nafter  %q", before, after)
	}
}

func TestRunPrintsNothingAndSucceedsWithoutFindings(t *testing.T) {
	ctx := context.Background()
	harness := start(t)
	seedUser(ctx, t, harness, "scim", "B\u00fcro")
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
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT coalesce(string_agg(id::text || '=' || coalesce(display_name, '<null>') || '/' || coalesce(display_name_source, '-'), '|' ORDER BY id), '') FROM users`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}
