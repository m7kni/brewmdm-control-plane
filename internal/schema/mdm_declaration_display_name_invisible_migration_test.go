package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The step extends the declaration display name CHECK to the invisible format
// characters. Names already stored are kept and reported, never rewritten, so
// the new constraint is added NOT VALID: it binds every later insert and update
// of a row and leaves the rows that predate it as they are. The step is found
// by what it adds, so renumbering it does not touch this test.
func TestMDMDeclarationDisplayNameInvisibleMigrationKeepsStoredNamesAndRefusesNewOnes(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("mdm_declarations_display_name_invisible_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no migration step adds mdm_declarations_display_name_invisible_check")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index].FromDigest || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the display name step does not map its prior snapshot to its target")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_declarations_display_name_invisible_check")) || !bytes.Contains(target.SQL, []byte("mdm_declarations_display_name_invisible_check")) {
		t.Fatal("the display name step is not the one that adds the constraint")
	}

	fpApply(ctx, t, harness, target)
	fresh := fpCatalogFingerprint(ctx, t, harness)
	harness.Reset(t)
	fpApply(ctx, t, harness, prior)

	// Names the prior CHECK accepts and the new rule refuses.
	stored := map[string]string{
		"line":  "legacy\u2028name",
		"para":  "legacy\u2029name",
		"ltr":   "legacy\u200ename",
		"rtl":   "legacy\u200fname",
		"alm":   "legacy\u061cname",
		"zwsp":  "legacy\u200bname",
		"zwnj":  "legacy\u200cname",
		"zwj":   "legacy\u200dname",
		"wj":    "legacy\u2060name",
		"bom":   "legacy\ufeffname",
		"clean": "Front desk Macs",
	}
	pool := harness.MigrationPool()
	ids := map[string]uuid.UUID{}
	for key, name := range stored {
		id := uuid.New()
		ids[key] = id
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, display_name) VALUES ($1, 'activation', 'com.apple.activation.simple', $2, $3)`, id, "com.example.legacy."+key, name); err != nil {
			t.Fatalf("seed %s on the prior schema: %v", key, err)
		}
	}

	fpApply(ctx, t, harness, target)
	if got := fpCatalogFingerprint(ctx, t, harness); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	var validated bool
	if err := pool.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid = 'mdm_declarations'::regclass AND conname = 'mdm_declarations_display_name_invisible_check'`).Scan(&validated); err != nil {
		t.Fatalf("read the new constraint: %v", err)
	}
	if validated {
		t.Fatal("the constraint is validated, so it would have rewritten or refused the stored names")
	}

	// Every stored name is kept byte for byte.
	for key, name := range stored {
		var got string
		if err := pool.QueryRow(ctx, `SELECT display_name FROM mdm_declarations WHERE id = $1`, ids[key]).Scan(&got); err != nil || got != name {
			t.Fatalf("stored name %s = %q, %v, want it kept as %q", key, got, err, name)
		}
	}

	// The constraint binds a stored row on its next write, so the name has to be
	// repaired first; renaming it, or clearing it, is the repair.
	app := harness.ApplicationPool()
	var violation *pgconn.PgError
	if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET identifier = identifier || '.x' WHERE id = $1`, ids["zwsp"]); !errors.As(err, &violation) || violation.Code != "23514" {
		t.Fatalf("an unrelated update of a row still holding a refused name = %v, want a check violation", err)
	}
	if _, err := app.Exec(ctx, `UPDATE mdm_declarations SET display_name = 'Repaired' WHERE id = $1`, ids["zwsp"]); err != nil {
		t.Fatalf("renaming a stored refused name: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE mdm_declarations SET display_name = NULL WHERE id = $1`, ids["bom"]); err != nil {
		t.Fatalf("clearing a stored refused name: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET identifier = identifier || '.x' WHERE id = $1`, ids["clean"]); err != nil {
		t.Fatalf("a clean stored row is unaffected: %v", err)
	}

	// Every later write is refused, per class.
	fresh1 := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier) VALUES ($1, 'activation', 'com.apple.activation.simple', 'com.example.after')`, fresh1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a\u2028b", "a\u2029b", "a\u200eb", "a\u200fb", "a\u061cb", "a\u200bb", "a\u200cb", "a\u200db", "a\u2060b", "a\ufeffb", "\ufeffa", "a\u2060"} {
		_, err := app.Exec(ctx, `UPDATE mdm_declarations SET display_name = $2 WHERE id = $1`, fresh1, name)
		if !invisibleViolation(err) {
			t.Errorf("update storing %q = %v, want SQLSTATE 23514 from mdm_declarations_display_name_invisible_check", name, err)
		}
		_, err = pool.Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, display_name) VALUES ($1, 'activation', 'com.apple.activation.simple', $2, $3)`, uuid.New(), "com.example.insert."+uuid.NewString(), name)
		if !invisibleViolation(err) {
			t.Errorf("insert storing %q = %v, want SQLSTATE 23514 from mdm_declarations_display_name_invisible_check", name, err)
		}
	}
	for _, name := range []string{"Front desk Macs", "Büro – Ünï", "hair\u200aspace", "hyphen\u2010ated"} {
		if _, err := app.Exec(ctx, `UPDATE mdm_declarations SET display_name = $2 WHERE id = $1`, fresh1, name); err != nil {
			t.Errorf("update refused ordinary name %q: %v", name, err)
		}
	}
}

// invisibleViolation reports whether err is the invisible-character CHECK
// refusing a write, not some other failure (a permission error, another CHECK).
func invisibleViolation(err error) bool {
	var violation *pgconn.PgError
	return errors.As(err, &violation) && violation.Code == "23514" && violation.ConstraintName == "mdm_declarations_display_name_invisible_check"
}
