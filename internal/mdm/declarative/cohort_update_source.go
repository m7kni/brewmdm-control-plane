package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// CohortUpdateSourcePrefix is the identifier prefix of the enforcement
// declarations an enforce-latest publication prepares (BMC-0404 AC3).
const CohortUpdateSourcePrefix = updateenforcement.LatestSourcePrefix

// ErrCohortUpdateSourceReserved refuses an operator write to a declaration an
// enforce-latest publication owns: one under CohortUpdateSourcePrefix, or one a
// group link references. Such a declaration changes only through a new prepare
// and the cohort publish.
var ErrCohortUpdateSourceReserved = errors.New("declaration is owned by an enforce-latest publication")

// CohortUpdateSourceReservedTx reports whether a declaration is owned by an
// enforce-latest publication (BMC-0404 AC3).
func CohortUpdateSourceReservedTx(ctx context.Context, tx pgx.Tx, declarationID uuid.UUID) (bool, error) {
	var reserved bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declarations WHERE id=$1 AND starts_with(identifier,$2)) OR EXISTS(SELECT 1 FROM mdm_update_latest_group_links WHERE declaration_id=$1)`, declarationID, CohortUpdateSourcePrefix).Scan(&reserved)
	return reserved, err
}

// CohortUpdateSourceOrphanedTx reports whether a reserved enforce-latest
// declaration has lost its group (BMC-0447): it is under
// CohortUpdateSourcePrefix, no link references it, and no linked workload has
// ever carried it. That is the state an intent clear (or a vanished group
// record) leaves behind once the link cascades away. Such a declaration's
// delivered enforcement is withdrawn by an Owner configuration withdrawal; a
// declaration any link still references or delivers stays reserved to that
// group's prepared publication.
func CohortUpdateSourceOrphanedTx(ctx context.Context, tx pgx.Tx, declarationID uuid.UUID) (bool, error) {
	var orphaned bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declarations WHERE id=$1 AND starts_with(identifier,$2))
 AND NOT EXISTS(SELECT 1 FROM mdm_update_latest_group_links WHERE declaration_id=$1)
 AND NOT EXISTS(SELECT 1 FROM mdm_update_latest_group_links l JOIN mdm_cohort_desired_revisions r ON r.workload_id=l.workload_id WHERE r.body->>'declarationId'=$1::text)`, declarationID, CohortUpdateSourcePrefix).Scan(&orphaned)
	return orphaned, err
}

// refuseCohortUpdateSource is the operator-route guard: a reserved declaration
// is an invalid request, never a silent no-op.
func refuseCohortUpdateSource(ctx context.Context, tx pgx.Tx, declarationID uuid.UUID) error {
	reserved, err := CohortUpdateSourceReservedTx(ctx, tx, declarationID)
	if err != nil {
		return ErrOperatorUnavailable
	}
	if reserved {
		return errors.Join(ErrOperatorInvalidRequest, ErrCohortUpdateSourceReserved)
	}
	return nil
}

// ErrCohortUpdateSourceInvalid refuses a cohort update source that is not a
// valid software update enforcement under the reserved prefix.
var ErrCohortUpdateSourceInvalid = errors.New("cohort update source is invalid")

// CreateCohortUpdateSourceTx creates one new operator-origin
// softwareupdate.enforcement.specific declaration with no assignment, in the
// caller's transaction. It is the source a cohort update workload references:
// it reaches a device only when a cohort publication materialises it, under
// the cohort deadline continuity floor, which is why it can carry no
// enrolment and is never revised (each accepted target is a new declaration).
// The payload is checked by the same enforcement validation Save applies;
// the enrolment-specific checks run when the cohort materialises it.
func CreateCohortUpdateSourceTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, identifier string, payload []byte) (uuid.UUID, error) {
	if tx == nil || actor == uuid.Nil || !strings.HasPrefix(identifier, CohortUpdateSourcePrefix) || len(identifier) == len(CohortUpdateSourcePrefix) {
		return uuid.Nil, ErrCohortUpdateSourceInvalid
	}
	var object map[string]any
	if err := json.Unmarshal(payload, &object); err != nil || object == nil {
		return uuid.Nil, ErrCohortUpdateSourceInvalid
	}
	if err := validateUpdateEnforcementPayload(updateenforcement.DeclarationType, payload); err != nil {
		return uuid.Nil, errors.Join(ErrCohortUpdateSourceInvalid, err)
	}
	queries := mdmdb.New(tx)
	id, revision := uuid.New(), uuid.New()
	if err := queries.CreateMDMDeclaration(ctx, mdmdb.CreateMDMDeclarationParams{ID: pgconv.ZeroToNullUUID(id), DeclarationClass: "configuration", DeclarationType: updateenforcement.DeclarationType, Identifier: identifier}); err != nil {
		return uuid.Nil, err
	}
	if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(id)); err != nil {
		return uuid.Nil, err
	}
	if err := insertOperatorRevision(ctx, tx, revision, id, payload, actor); err != nil {
		return uuid.Nil, err
	}
	updated, err := queries.SetMDMDeclarationCurrentRevision(ctx, mdmdb.SetMDMDeclarationCurrentRevisionParams{DeclarationID: pgconv.ZeroToNullUUID(id), RevisionID: pgconv.ZeroToNullUUID(revision)})
	if err != nil {
		return uuid.Nil, err
	}
	if updated != 1 {
		return uuid.Nil, errors.New("cohort update source revision was not selected")
	}
	return id, nil
}
