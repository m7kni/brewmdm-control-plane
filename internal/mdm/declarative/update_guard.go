package declarative

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Software update enforcement refusals are state conflicts: the same request
// is valid against a device without the conflicting enforcement. Exact audited
// acknowledgements are enforced by the shared continuity transaction boundary.
var (
	ErrUpdateDeadlineExtended     = fmt.Errorf("%w: the software update enforcement would move an assigned device's deadline later for the same target OS", ErrOperatorConflict)
	ErrUpdateDeadlineUnverifiable = fmt.Errorf("%w: the assigned software update enforcement cannot be read, so the change cannot be shown not to extend its deadline", ErrOperatorConflict)
	// ErrUpdateEnforcementInvalid is a validation refusal (400), not a conflict.
	ErrUpdateEnforcementInvalid = errors.New("software update enforcement target OS version, build version or device-local deadline does not follow the pinned schema")
	ErrSecondUpdateEnforcement  = fmt.Errorf("%w: the device already has a software update enforcement for the same target", ErrOperatorConflict)
	ErrSecondUpdateSettings     = fmt.Errorf("%w: the device already has a different software update settings declaration", ErrOperatorConflict)
	// ErrUnreadableUpdateEnforcement: an enforcement on the device, usually a
	// row stored before Save validated update values, cannot be read, so no
	// other enforcement can be shown to target a different update.
	// ErrUnreadableAssignedEnforcement: the enforcement being assigned is the
	// unreadable one (a legacy row), not the device's.
	ErrUnreadableAssignedEnforcement = fmt.Errorf("%w: the software update enforcement being assigned cannot be read, so it cannot be shown to target a different update from the device's enforcement", ErrOperatorConflict)
	ErrUnreadableUpdateEnforcement   = fmt.Errorf("%w: the device has a software update enforcement that cannot be read, so another enforcement cannot be shown to target a different update", ErrOperatorConflict)
)

// validateUpdateEnforcementPayload refuses an enforcement whose target OS or
// device-local deadline does not follow Apple's pinned schema: a dotted OS
// version number, an optional build such as 20A242 or 20A242a, and
// `yyyy-mm-ddThh:mm:ss` with no offset or fraction.
func validateUpdateEnforcementPayload(declarationType string, payload []byte) error {
	if declarationType != updateenforcement.DeclarationType {
		return nil
	}
	if _, err := updateenforcement.Parse(payload); err != nil {
		return errors.Join(errDeclarationValidation, ErrUpdateEnforcementInvalid, err)
	}
	return nil
}

// guardUpdateDeadline refuses a revision of an assigned enforcement that would
// move its devices' deadline later. Every assigned device, cohort-materialised
// or native, receives the declaration's current revision, so the current
// revision is each device's effective enforcement from this declaration. No
// current revision means no effective deadline to extend.
func guardUpdateDeadline(declarationType string, assigned bool, current, next []byte) error {
	if declarationType != updateenforcement.DeclarationType || !assigned || len(current) == 0 {
		return nil
	}
	switch updateenforcement.CheckPayloads(current, next) {
	case updateenforcement.Extended:
		return ErrUpdateDeadlineExtended
	case updateenforcement.Unverifiable:
		return ErrUpdateDeadlineUnverifiable
	default:
		return nil
	}
}

// guardSecondUpdateEnforcement also keeps softwareupdate.settings exclusive per
// enrolment across native and cohort assignments. The same declaration identity
// is not a competitor; settings and enforcement may coexist without inspecting
// Notifications, Deferrals or AutomaticActions.
// It refuses an enforcement on a device that already
// receives a different enforcement declaration for the same target
// (updateenforcement.Competes). Apple allows several enforcement.specific
// declarations per device, so different targets, such as a supplemental build
// beside its base version, are allowed. An unreadable side competes with every
// enforcement. The caller holds the enrolment manifest locks, so a concurrent
// assignment to the same device is serialised behind it.
func guardSecondUpdateEnforcement(ctx context.Context, tx pgx.Tx, declarationID uuid.UUID, declarationType string, payload []byte, enrolments []uuid.UUID) error {
	if len(enrolments) == 0 {
		return nil
	}
	if declarationType == "com.apple.configuration.softwareupdate.settings" {
		var competing bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE a.enrolment_id=ANY($1::uuid[]) AND d.declaration_type=$2 AND d.id<>$3)`, enrolments, declarationType, declarationID).Scan(&competing); err != nil {
			return err
		}
		if competing {
			return ErrSecondUpdateSettings
		}
		return nil
	}
	if declarationType != updateenforcement.DeclarationType {
		return nil
	}
	_, proposedErr := updateenforcement.Parse(payload)
	rows, err := tx.Query(ctx, `SELECT DISTINCT r.payload FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE a.enrolment_id=ANY($1::uuid[]) AND d.declaration_type=$2 AND d.id<>$3`, enrolments, declarationType, declarationID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var other []byte
		if err := rows.Scan(&other); err != nil {
			return err
		}
		if competes, unreadable := updateenforcement.Competes(other, payload); competes {
			if unreadable && proposedErr != nil {
				return ErrUnreadableAssignedEnforcement
			}
			if unreadable {
				return ErrUnreadableUpdateEnforcement
			}
			return ErrSecondUpdateEnforcement
		}
	}
	return rows.Err()
}

// assignOperatorTx uses the same target, duplicate and continuity guards as
// every engine assignment and returns the class needed for an operator receipt.
func (engine *PostgresEngine) assignOperatorTx(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID, who *operatorActor, scopes ...*mdmboundary.TargetMutationScope) (assignmentReceiptClass, error) {
	return engine.assignTxWithReceiptClass(ctx, tx, declarationID, enrolmentID, who, scopes...)
}
