package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// A builder that loaded a declaration before a cohort materialised the same
// enrolment can still send a direct unassignment. The server, not the console,
// must keep that row: only the cohort's own withdrawal primitives remove it.
func TestDirectUnassignmentRefusesCohortOwnedAssignment(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	service := newOperatorFixtureService(f)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	saved, err := service.Save(ctx, f.session, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.cohort-owned-unassign", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{f.enrolmentA.String(), f.enrolmentB.String()}}, "cohort-unassign-save-key")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(saved.Body, &receipt); err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(receipt.DeclarationID)
	count := func(enrolment uuid.UUID) int {
		t.Helper()
		var rows int
		if err := f.harness.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, enrolment).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	// The cohort now owns the assignment at enrolment A.
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_declaration_assignments SET cohort_workload_id=$1 WHERE declaration_id=$2 AND enrolment_id=$3`, uuid.New(), declaration, f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, f)

	_, err = service.Unassign(ctx, f.session, receipt.DeclarationID, f.enrolmentA.String(), "cohort-unassign-op-key-1")
	if !errors.Is(err, ErrOperatorConflict) || OperatorConflictCause(err) != "cohort-owned-assignment" {
		t.Fatalf("operator unassign of a cohort-owned row = %v (cause %q)", err, OperatorConflictCause(err))
	}
	requireOperatorEffectsUnchanged(t, f, before)

	if err := engine.Unassign(ctx, declaration, f.enrolmentA); !errors.Is(err, ErrCohortOwnedAssignment) {
		t.Fatalf("engine unassign of a cohort-owned row = %v", err)
	}
	requireOperatorEffectsUnchanged(t, f, before)
	if count(f.enrolmentA) != 1 {
		t.Fatal("a refused direct unassignment removed the cohort-owned row")
	}

	// A direct sibling of the same declaration stays removable.
	if _, err := service.Unassign(ctx, f.session, receipt.DeclarationID, f.enrolmentB.String(), "cohort-unassign-op-key-2"); err != nil {
		t.Fatalf("direct unassign of a direct row: %v", err)
	}
	if count(f.enrolmentB) != 0 || count(f.enrolmentA) != 1 {
		t.Fatalf("rows after direct sibling unassign: A=%d B=%d", count(f.enrolmentA), count(f.enrolmentB))
	}

	// The cohort's own primitive still removes the cohort-owned row.
	tx, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{f.enrolmentA}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.UnassignCohortTx(ctx, tx, scope, declaration, f.enrolmentA); err != nil {
		t.Fatalf("cohort unassign of a cohort-owned row: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if count(f.enrolmentA) != 0 {
		t.Fatal("the cohort primitive did not remove its own row")
	}
}
