package declarative

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// AssignCohortTx uses the same reserved-origin, target validation and persisted
// manifest path as ordinary assignment, in the caller's publication transaction.
func (e *PostgresEngine) AssignCohortTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, declarationID, enrolmentID uuid.UUID) error {
	return e.assignTx(ctx, tx, declarationID, enrolmentID, nil, scope)
}

func (e *PostgresEngine) UnassignCohortTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, declarationID, enrolmentID uuid.UUID) error {
	return e.unassignTx(ctx, tx, declarationID, enrolmentID, true, scope)
}

// CohortDeclaration is one exact declaration revision, read once and validated
// against each target of a cohort.
type CohortDeclaration struct {
	class, kind, identifier string
	payload                 map[string]any
	customPredicatesEnabled bool
}

// ReadCohortDeclarationTx is the declaration part of the read-only half of
// ordinary assignment. A refusal here holds for every target.
func (e *PostgresEngine) ReadCohortDeclarationTx(ctx context.Context, tx pgx.Tx, declarationID, revisionID uuid.UUID) (*CohortDeclaration, error) {
	if e == nil || tx == nil {
		return nil, ErrDeclarationNotFound
	}
	var class, kind, identifier, origin string
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT d.declaration_class,d.declaration_type,d.identifier,d.origin,r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id WHERE d.id=$1 AND r.id=$2`, declarationID, revisionID).Scan(&class, &kind, &identifier, &origin, &raw); err != nil {
		return nil, err
	}
	if origin != "operator" {
		return nil, ErrProfileRouteDeclarationReserved
	}
	if hasProtectedHeaders(kind, raw) {
		return nil, ErrOperatorForbidden
	}
	if reservedServerCapabilities(kind, identifier) {
		return nil, ErrServerCapabilitiesReserved
	}
	payload, err := decodeDeclarationPayload(raw)
	if err != nil {
		return nil, err
	}
	return &CohortDeclaration{class: class, kind: kind, identifier: identifier, payload: storedPayloadForValidation(kind, payload), customPredicatesEnabled: e.customPredicatesEnabled}, nil
}

// ValidateTargetTx is the target part of the read-only half of ordinary
// assignment. Preview and publication use the same generated target/capability
// checks as assignTx. The target is the enrolment's current validation target.
// It reads only for a declaration a device can hold one of.
func (d *CohortDeclaration) ValidateTargetTx(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, target schema.Target) error {
	// The manifest target offers no enrolment axis until supervision is known.
	axisKnown := target.Enrollment == "user" || target.SupervisionKnown
	return validateDeclarationForManifestTarget(ctx, tx, d.class, d.kind, d.identifier, d.payload, pgconv.ZeroToNullUUID(enrolmentID), axisKnown, target, d.customPredicatesEnabled)
}

// MaterialiseExactCohortTx preserves exact assignment custody under the native
// declaration/manifest locks. A replacement at the same pair is never adopted
// or deleted merely because the declaration UUID is equal.
func (e *PostgresEngine) MaterialiseExactCohortTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, authority *mdm.AcceptedCohortAuthority, priorAssignment, priorDeclaration *uuid.UUID, declaration, revision uuid.UUID) (uuid.UUID, error) {
	if err := authority.Require(tx, scope, "declaration"); err != nil {
		if err = authority.Require(tx, scope, "update-policy"); err != nil {
			return uuid.Nil, err
		}
	}
	q := mdmdb.New(tx)
	ids := []uuid.UUID{declaration}
	if priorDeclaration != nil && *priorDeclaration != declaration {
		ids = append(ids, *priorDeclaration)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	for _, id := range ids {
		if err := q.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(id)); err != nil {
			return uuid.Nil, err
		}
	}
	if err := lockEnrolmentManifests(ctx, q, []pgtype.UUID{pgconv.ZeroToNullUUID(authority.EnrolmentID())}); err != nil {
		return uuid.Nil, err
	}
	if priorDeclaration != nil {
		var replacement bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND (id<>$3 OR cohort_workload_id IS DISTINCT FROM $4))`, *priorDeclaration, authority.EnrolmentID(), priorAssignment, authority.WorkloadID()).Scan(&replacement); err != nil {
			return uuid.Nil, err
		}
		if replacement {
			return uuid.Nil, ErrDeclarationNotFound
		}
	}
	if priorDeclaration != nil {
		var current uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND cohort_workload_id=$3 FOR UPDATE`, *priorDeclaration, authority.EnrolmentID(), authority.WorkloadID()).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, err
		}
		if err == nil && (priorAssignment == nil || current != *priorAssignment) {
			return uuid.Nil, ErrDeclarationNotFound
		}
		if err == nil && (!authority.Present() || *priorDeclaration != declaration) {
			tag, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments WHERE id=$1 AND declaration_id=$2 AND enrolment_id=$3`, *priorAssignment, *priorDeclaration, authority.EnrolmentID())
			if err != nil {
				return uuid.Nil, err
			}
			if tag.RowsAffected() != 1 {
				return uuid.Nil, ErrDeclarationNotFound
			}
			// A replacement's assignTx evaluates the final set. Do not
			// settle debt against the temporary set between delete and insert.
			if !authority.Present() {
				if err = recomputeManifest(ctx, q, pgconv.ZeroToNullUUID(authority.EnrolmentID()), e.statusSubscriptionsEnabled); err != nil {
					return uuid.Nil, err
				}
			}
		}
	}
	if !authority.Present() {
		if priorAssignment != nil {
			return *priorAssignment, nil
		}
		return uuid.Nil, nil
	}
	var actualRevision uuid.UUID
	var kind, identifier string
	var payload []byte
	if err := tx.QueryRow(ctx, `SELECT d.current_revision_id,d.declaration_type,d.identifier,r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id WHERE d.id=$1`, declaration).Scan(&actualRevision, &kind, &identifier, &payload); err != nil {
		return uuid.Nil, err
	}
	if actualRevision != revision {
		return uuid.Nil, ErrDeclarationNotFound
	}
	if kind == updateenforcement.DeclarationType && strings.HasPrefix(identifier, updateenforcement.LatestIOSSourcePrefix) {
		refusal, err := IOSUpdateCapabilityRefusalTx(ctx, tx, authority.EnrolmentID())
		if err != nil {
			return uuid.Nil, err
		}
		if refusal != "" {
			return uuid.Nil, errEligibilityUnavailable
		}
	}
	if hasProtectedHeaders(kind, payload) {
		return uuid.Nil, ErrOperatorForbidden
	}
	var assignment uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND cohort_workload_id=$3 FOR UPDATE`, declaration, authority.EnrolmentID(), authority.WorkloadID()).Scan(&assignment)
	if err == nil {
		if priorAssignment == nil || assignment != *priorAssignment {
			return uuid.Nil, ErrDeclarationNotFound
		}
		return assignment, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	// A group's cohort takes precedence over an all-devices assignment of the
	// same declaration: assignTx takes that row over under its locks, and the
	// fleet claim returns when the cohort leaves.
	var occupied bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND standing_assignment_id IS NULL)`, declaration, authority.EnrolmentID()).Scan(&occupied); err != nil {
		return uuid.Nil, err
	}
	if occupied {
		return uuid.Nil, ErrDeclarationNotFound
	}
	if err = e.assignTx(ctx, tx, declaration, authority.EnrolmentID(), nil, scope); err != nil {
		return uuid.Nil, err
	}
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, authority.EnrolmentID()).Scan(&assignment)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE mdm_declaration_assignments SET cohort_workload_id=$2 WHERE id=$1`, assignment, authority.WorkloadID())
	}
	return assignment, err
}
