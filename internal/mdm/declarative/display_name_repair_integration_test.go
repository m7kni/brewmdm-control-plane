package declarative

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// legacyRefusedName stores a name the invisible-character constraint refuses, as
// a row written before that constraint existed would hold it: the constraint is
// dropped, the name written, and the constraint restored from its own catalog
// definition (NOT VALID, exactly how the migration leaves such a row), so this
// helper never carries a second copy of the rule.
func legacyRefusedName(t *testing.T, fixture operatorFixture, id, name string) {
	t.Helper()
	ctx := context.Background()
	pool := fixture.harness.MigrationPool()
	var definition string
	if err := pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'mdm_declarations'::regclass AND conname = 'mdm_declarations_display_name_invisible_check'`).Scan(&definition); err != nil {
		t.Fatalf("read the constraint definition: %v", err)
	}
	if !strings.HasPrefix(definition, "CHECK (") || !strings.HasSuffix(definition, " NOT VALID") {
		t.Fatalf("constraint definition %q is not a NOT VALID CHECK", definition)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_display_name_invisible_check`); err != nil {
		t.Fatalf("drop the constraint: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET display_name = $2 WHERE id = $1`, id, name); err != nil {
		t.Fatalf("store the legacy name: %v", err)
	}
	// The definition is the catalog's own text for this constraint, never input.
	if _, err := pool.Exec(ctx, `ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_display_name_invisible_check `+definition); err != nil {
		t.Fatalf("restore the constraint NOT VALID: %v", err)
	}
}

// A declaration still holding a stored name the rule now refuses answers a
// named refusal instead of an opaque failure, changes nothing, and is repaired
// by a rename, by clearing the name, or by a save that sends a valid name.
func TestSaveOfADeclarationWithAStoredRefusedNameNamesTheRepair(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	create := func(identifier string) string {
		t.Helper()
		result, err := service.Save(ctx, fixture.session, OperatorSaveRequest{
			DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier,
			Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}, DisplayName: "Front desk Macs",
		}, "repair-create-"+identifier+"-key")
		if err != nil || result.Status != 200 {
			t.Fatalf("create %s = %#v, %v", identifier, result, err)
		}
		return savedDeclarationID(t, result)
	}
	edit := func(id, identifier, payload, name string) (OperatorResult, error) {
		return service.Save(ctx, fixture.session, OperatorSaveRequest{
			DeclarationID: id, DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier,
			Payload: []byte(payload), DisplayName: name,
		}, "repair-edit-"+uuid.NewString())
	}

	id := create("com.example.repair.a")
	legacyRefusedName(t, fixture, id, "legacy\u200bname")
	before := readRenameState(t, fixture, id)

	// Save without a name: the named refusal, nothing changed.
	_, err := edit(id, "com.example.repair.a", `{"StandardConfigurations":["one"]}`, "")
	if !errors.Is(err, ErrDisplayNameNeedsRepair) || !errors.Is(err, ErrOperatorConflict) || DisplayNameRepairCause(err) != "display-name-needs-repair" {
		t.Fatalf("save error = %v, want the named display-name refusal joined with a conflict", err)
	}
	if after := readRenameState(t, fixture, id); !equalRenameState(before, after) {
		t.Fatalf("a refused save changed the declaration:\nbefore %+v\nafter  %+v", before, after)
	}
	// An ordinary conflict keeps no repair cause.
	if _, err := service.Save(ctx, fixture.session, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.repair.a", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}, "repair-duplicate-key"); !errors.Is(err, ErrOperatorConflict) || DisplayNameRepairCause(err) != "" {
		t.Fatalf("duplicate identifier error = %v, want a plain conflict", err)
	}

	// Renaming to a valid name repairs the row, and the same save now works.
	if result, err := service.Rename(ctx, fixture.session, id, "Reception Macs"); err != nil || result.Status != 200 {
		t.Fatalf("rename = %#v, %v", result, err)
	}
	if result, err := edit(id, "com.example.repair.a", `{"StandardConfigurations":["one"]}`, ""); err != nil || result.Status != 200 {
		t.Fatalf("save after the rename = %#v, %v", result, err)
	}

	// Clearing the name repairs it too.
	cleared := create("com.example.repair.b")
	legacyRefusedName(t, fixture, cleared, "legacy\ufeffname")
	if _, err := edit(cleared, "com.example.repair.b", `{"StandardConfigurations":["one"]}`, ""); !errors.Is(err, ErrDisplayNameNeedsRepair) {
		t.Fatalf("save error = %v, want the named refusal", err)
	}
	if result, err := service.Rename(ctx, fixture.session, cleared, ""); err != nil || result.Status != 200 {
		t.Fatalf("clearing rename = %#v, %v", result, err)
	}
	if result, err := edit(cleared, "com.example.repair.b", `{"StandardConfigurations":["one"]}`, ""); err != nil || result.Status != 200 {
		t.Fatalf("save after clearing = %#v, %v", result, err)
	}

	// A save that sends a valid name repairs the row in the same transaction.
	renamed := create("com.example.repair.c")
	legacyRefusedName(t, fixture, renamed, "legacy\u2028name")
	if result, err := edit(renamed, "com.example.repair.c", `{"StandardConfigurations":["one"]}`, "Repaired in the save"); err != nil || result.Status != 200 {
		t.Fatalf("save with a valid name = %#v, %v", result, err)
	}
	if state := readRenameState(t, fixture, renamed); state.Name == nil || *state.Name != "Repaired in the save" || state.Revisions != 2 {
		t.Fatalf("state after a repairing save = %+v", state)
	}
}

func equalRenameState(left, right declarationRenameState) bool {
	if (left.Name == nil) != (right.Name == nil) || (left.Name != nil && *left.Name != *right.Name) || left.CurrentID != right.CurrentID || left.Revisions != right.Revisions || len(left.ManifestTokens) != len(right.ManifestTokens) {
		return false
	}
	for key, value := range left.ManifestTokens {
		if right.ManifestTokens[key] != value {
			return false
		}
	}
	return true
}
