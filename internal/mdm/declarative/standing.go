package declarative

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Fleet-wide native declaration assignment (#3057).
//
// A standing claim is an all-devices layer assignment whose revision names a
// saved native declaration. It never freezes an audience. Every manifest
// evaluation of an enrolment (an assignment write, a device read, a status
// report and the maintenance sweep) reconciles the ordinary assignment rows
// that standing claims own there, so a device enrolled later receives them in
// its first evaluated manifest, and a device that leaves the audience loses
// them. Delivery then follows the declaration's current revision, as every
// other native assignment does.
//
// Precedence is row ownership. A direct (device) or cohort (group) row for the
// same declaration is never adopted or removed by a standing claim, and either
// takes over a standing-owned row. Removing it again hands the row back.

// ErrStandingOwnedAssignment refuses a direct unassignment of a row an
// all-devices assignment owns. An exclusion group or a platform narrows the
// fleet assignment instead.
var ErrStandingOwnedAssignment = errors.New("declaration assignment is owned by an all-devices assignment")

// ErrStandingDeclarationRefused means the declaration cannot be assigned to
// all devices: it is archived, server-owned, or needs per-target authority.
var ErrStandingDeclarationRefused = errors.New("declaration cannot be assigned to all devices")

// StandingRefusal carries the fixed cause a declaration cannot be assigned to
// all devices. It is a closed code, never a value from the declaration.
type StandingRefusal struct{ Cause string }

func (e *StandingRefusal) Error() string { return ErrStandingDeclarationRefused.Error() }

func (e *StandingRefusal) Is(target error) bool { return target == ErrStandingDeclarationRefused }

const standingOwnedAssignmentCause = "standing-owned-assignment"

// StandingAssignableTx returns the current revision of a declaration that may
// be assigned to all devices.
func StandingAssignableTx(ctx context.Context, tx pgx.Tx, declarationID uuid.UUID) (uuid.UUID, error) {
	var revision uuid.UUID
	var kind, identifier, origin string
	var archived bool
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT d.current_revision_id,d.declaration_type,d.identifier,d.origin,d.archived_at IS NOT NULL,r.payload
FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id
WHERE d.id=$1 FOR KEY SHARE OF d`, declarationID).Scan(&revision, &kind, &identifier, &origin, &archived, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrDeclarationNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}
	if archived {
		return uuid.Nil, &StandingRefusal{Cause: "standing-archived"}
	}
	if cause := standingRefusalCause(kind, identifier, origin, raw); cause != "" {
		return uuid.Nil, &StandingRefusal{Cause: cause}
	}
	reserved, err := CohortUpdateSourceReservedTx(ctx, tx, declarationID)
	if err != nil {
		return uuid.Nil, err
	}
	if reserved {
		return uuid.Nil, &StandingRefusal{Cause: "standing-update-source"}
	}
	return revision, nil
}

// standingDeclarationShape keeps fleet assignment to operator declarations
// that ordinary assignment accepts without per-target authority: update
// deadlines need acknowledgement, protected values need their own authority,
// and server, package and route declarations have their own producers.
func standingDeclarationShape(kind, identifier, origin string, raw []byte) bool {
	return standingRefusalCause(kind, identifier, origin, raw) == ""
}

// standingRefusalCause names why a declaration is not assignable to all
// devices, or is empty when it is. The codes are fixed words the console
// explains; none carries a value from the declaration.
func standingRefusalCause(kind, identifier, origin string, raw []byte) string {
	switch {
	case origin != "operator":
		return "standing-not-operator"
	case kind == updateenforcement.DeclarationType:
		return "standing-update-deadline"
	case hasProtectedHeaders(kind, raw):
		return "standing-protected-values"
	case reservedServerCapabilities(kind, identifier),
		strings.HasPrefix(identifier, OptionalPackagePrefix),
		strings.HasPrefix(identifier, updateenforcement.LatestIOSSourcePrefix):
		return "standing-server-owned"
	}
	payload, err := decodeDeclarationPayload(raw)
	switch {
	case err != nil || validateRawNumbers(kind, raw) != nil:
		return "standing-unreadable-payload"
	case nonPublicBetaProgramme(kind, payload):
		return "standing-beta-programme"
	case referencesStatusSubscription(kind, payload):
		return "standing-status-subscription"
	case referencesProfileRouteConfiguration(kind, payload):
		return "standing-profile-route"
	}
	return ""
}

// reconcileStandingDeclarations brings one enrolment's standing-owned rows in
// line with the current all-devices claims, before its manifest is evaluated.
// The caller holds the enrolment's manifest evaluation. A declaration whose
// writer holds it now is skipped without waiting, and the next evaluation (at
// the latest the maintenance sweep) settles it: waiting here could invert the
// declaration-then-enrolment lock order every declaration writer uses.
func reconcileStandingDeclarations(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (bool, error) {
	claims, err := queries.ListMDMStandingDeclarationClaims(ctx, enrolmentID)
	if err != nil {
		return false, err
	}
	changed := false
	for _, claim := range claims {
		desired, owned := claim.DesiredAssignmentID, claim.OwnedAssignmentID
		switch {
		case desired.Valid && owned.Valid && desired.Bytes == owned.Bytes:
			continue
		case desired.Valid && owned.Valid:
			// Another current claim names the same declaration; the row and
			// what it delivers stay, only the owning claim changes.
			if _, err := queries.SetMDMStandingDeclarationAssignmentOwner(ctx, mdmdb.SetMDMStandingDeclarationAssignmentOwnerParams{
				NextAssignmentID: desired, DeclarationID: claim.DeclarationID, EnrolmentID: enrolmentID, PriorAssignmentID: owned,
			}); err != nil {
				return false, err
			}
		case owned.Valid:
			locked, err := queries.TryLockMDMDeclarationManifest(ctx, claim.DeclarationID)
			if err != nil {
				return false, err
			}
			if !locked {
				continue
			}
			if removed, err := queries.DeleteMDMStandingDeclarationAssignment(ctx, mdmdb.DeleteMDMStandingDeclarationAssignmentParams{
				DeclarationID: claim.DeclarationID, EnrolmentID: enrolmentID, StandingAssignmentID: owned,
			}); err != nil {
				return false, err
			} else if removed > 0 {
				changed = true
			}
		case desired.Valid && !claim.HeldElsewhere && !claim.Archived:
			locked, err := queries.TryLockMDMDeclarationManifest(ctx, claim.DeclarationID)
			if err != nil {
				return false, err
			}
			if !locked {
				continue
			}
			eligible, err := standingTargetEligible(ctx, queries, claim.DeclarationID, enrolmentID)
			if err != nil {
				return false, err
			}
			if !eligible {
				continue
			}
			if added, err := queries.CreateMDMStandingDeclarationAssignment(ctx, mdmdb.CreateMDMStandingDeclarationAssignmentParams{
				ID: pgconv.ZeroToNullUUID(uuid.New()), DeclarationID: claim.DeclarationID, EnrolmentID: enrolmentID, StandingAssignmentID: desired,
			}); err != nil {
				return false, err
			} else if added > 0 {
				changed = true
			}
		}
	}
	return changed, nil
}

// standingTargetEligible applies ordinary assignment's declaration and target
// checks to one enrolment. A target the declaration does not support is simply
// not reached; it never refuses the evaluation or a later edit for the fleet.
func standingTargetEligible(ctx context.Context, queries *mdmdb.Queries, declarationID, enrolmentID pgtype.UUID) (bool, error) {
	origin, err := queries.GetMDMDeclarationOrigin(ctx, declarationID)
	if err != nil {
		return false, err
	}
	declaration, err := queries.GetMDMDeclarationByID(ctx, declarationID)
	if err != nil {
		return false, err
	}
	eligible := standingPayloadEligibility(declaration.DeclarationClass, declaration.DeclarationType, declaration.Identifier, origin, declaration.Payload)
	if eligible == nil {
		return false, nil
	}
	target, err := validationtarget.Read(ctx, queries, uuid.UUID(enrolmentID.Bytes))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil && eligible(target), err
}

// standingPayloadEligibility uses exactly the same preparation and validation
// for manifest reconciliation and a read of the fleet's intended targets.
func standingPayloadEligibility(class, kind, identifier, origin string, raw []byte) func(schema.Target) bool {
	if !standingDeclarationShape(kind, identifier, origin, raw) {
		return nil
	}
	payload, err := decodeDeclarationPayload(raw)
	if err != nil {
		return nil
	}
	payload = storedPayloadForValidation(kind, payload)
	return func(target schema.Target) bool {
		// The manifest target's enrolment axis is known for User Enrollment
		// or when supervision is known. Saved custom predicates remain valid.
		return (target.Enrollment == "user" || target.SupervisionKnown) && validateSave(class, kind, identifier, payload, target, true) == nil
	}
}

// releaseStandingAssignment hands a standing-owned row to a direct or cohort
// writer of the same declaration and enrolment, which then inserts its own
// row. The caller holds both the declaration and the enrolment manifest locks.
func releaseStandingAssignment(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID) error {
	_, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND standing_assignment_id IS NOT NULL`, declarationID, enrolmentID)
	return err
}

// refuseStandingOwnedAssignment locks the row and reports
// ErrStandingOwnedAssignment when a standing claim owns it.
func refuseStandingOwnedAssignment(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID) error {
	var owned bool
	err := tx.QueryRow(ctx, `SELECT standing_assignment_id IS NOT NULL FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 FOR UPDATE`, declarationID, enrolmentID).Scan(&owned)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if owned {
		return ErrStandingOwnedAssignment
	}
	return nil
}
