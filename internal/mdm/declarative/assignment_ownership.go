package declarative

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrCohortOwnedAssignment refuses a direct unassignment of an assignment row
// the cohort materialiser owns (cohort_workload_id set). Only the cohort's own
// withdrawal primitives remove such a row.
var ErrCohortOwnedAssignment = errors.New("declaration assignment is owned by a cohort")

// cohortOwnedAssignmentCause is the allowlisted public cause of that refusal.
const cohortOwnedAssignmentCause = "cohort-owned-assignment"

// OperatorConflictCause is an allowlisted public reason for a 409, never
// internal detail. It is empty when the conflict carries no named cause.
func OperatorConflictCause(err error) string {
	if errors.Is(err, ErrOperatorConflict) && errors.Is(err, ErrCohortOwnedAssignment) {
		return cohortOwnedAssignmentCause
	}
	if errors.Is(err, ErrOperatorConflict) && errors.Is(err, ErrStandingOwnedAssignment) {
		return standingOwnedAssignmentCause
	}
	return ""
}

// refuseCohortOwnedAssignment locks the assignment row and reports
// ErrCohortOwnedAssignment when the cohort owns it. A missing row is left to
// the caller's own not-found handling. The row lock keeps a concurrent claim
// from landing between this check and the delete.
func refuseCohortOwnedAssignment(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID) error {
	var owned bool
	err := tx.QueryRow(ctx, `SELECT cohort_workload_id IS NOT NULL FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 FOR UPDATE`, declarationID, enrolmentID).Scan(&owned)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if owned {
		return ErrCohortOwnedAssignment
	}
	return nil
}
