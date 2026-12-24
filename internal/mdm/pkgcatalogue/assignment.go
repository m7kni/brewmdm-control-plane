package pkgcatalogue

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrAssignmentLimit means the item already has liveAssignmentsPerItem live
// assignments (package-catalogue-limits.v1.json); withdraw one first.
var ErrAssignmentLimit = errors.New("package catalogue item has its maximum of live assignments")

// Assignment version policies.
const (
	PolicyFixed          = "fixed"
	PolicyFollowApproved = "follow-approved"
)

// Assignment modes distinguish a required install from updating an installed app.
const (
	ModeRequired   = "required"
	ModeUpdateOnly = "update-only"
)

// AssignmentInput is an operator's standing assignment of an item to one
// enrolment or one device group. RevisionID is required for a fixed
// assignment and refused for one that follows approved releases. Either or
// both install prerequisites may be specified; neither creates an assignment.
type AssignmentInput struct {
	TargetKind         string `json:"targetKind"`
	TargetID           string `json:"targetId"`
	VersionPolicy      string `json:"versionPolicy"`
	RevisionID         string `json:"revisionId,omitempty"`
	Mode               string `json:"mode,omitempty"`
	ReleaseDelayDays   int    `json:"releaseDelayDays,omitempty"`
	DeadlineDays       int    `json:"deadlineDays,omitempty"`
	PrerequisiteItemID string `json:"prerequisiteItemId,omitempty"`
	MinimumOSVersion   string `json:"minimumOsVersion,omitempty"`
}

// Assignment is one recorded standing assignment.
type Assignment struct {
	ID                 string     `json:"id"`
	ItemID             string     `json:"itemId"`
	TargetKind         string     `json:"targetKind"`
	TargetID           string     `json:"targetId"`
	VersionPolicy      string     `json:"versionPolicy"`
	RevisionID         *string    `json:"revisionId"`
	Mode               string     `json:"mode"`
	ReleaseDelayDays   int        `json:"releaseDelayDays"`
	DeadlineDays       int        `json:"deadlineDays"`
	PrerequisiteItemID string     `json:"prerequisiteItemId,omitempty"`
	MinimumOSVersion   string     `json:"minimumOsVersion,omitempty"`
	CreatedAt          time.Time  `json:"createdAt"`
	CreatedByUserID    string     `json:"createdByUserId"`
	WithdrawnAt        *time.Time `json:"withdrawnAt"`
	WithdrawnByUserID  *string    `json:"withdrawnByUserId"`
	// Ownership is set while a fleet configuration apply owns the assignment.
	Ownership *codeownership.Metadata `json:"ownership,omitempty"`
}

// Assignments lists an item's assignments, live ones first, newest first.
type Assignments struct {
	Items     []Assignment `json:"items"`
	Truncated bool         `json:"truncated"`
}

const assignmentColumns = `a.id, a.item_id, a.target_kind, COALESCE(a.enrolment_id, a.group_id), a.version_policy, a.revision_id, a.created_at, a.created_by_user_id, a.withdrawn_at, a.withdrawn_by_user_id, COALESCE(a.prerequisite_item_id::text, ''), COALESCE(a.minimum_os_version, ''), a.mode, a.release_delay_days, a.deadline_days`

func scanAssignment(row pgx.Row) (Assignment, error) {
	var out Assignment
	var id, item, target, by uuid.UUID
	var revision, withdrawnBy pgtype.UUID
	var withdrawn pgtype.Timestamptz
	if err := row.Scan(&id, &item, &out.TargetKind, &target, &out.VersionPolicy, &revision, &out.CreatedAt, &by, &withdrawn, &withdrawnBy, &out.PrerequisiteItemID, &out.MinimumOSVersion, &out.Mode, &out.ReleaseDelayDays, &out.DeadlineDays); err != nil {
		return Assignment{}, err
	}
	out.ID, out.ItemID, out.TargetID, out.CreatedByUserID = id.String(), item.String(), target.String(), by.String()
	out.CreatedAt = out.CreatedAt.UTC()
	if revision.Valid {
		value := uuid.UUID(revision.Bytes).String()
		out.RevisionID = &value
	}
	if withdrawn.Valid {
		at := withdrawn.Time.UTC()
		out.WithdrawnAt = &at
	}
	if withdrawnBy.Valid {
		value := uuid.UUID(withdrawnBy.Bytes).String()
		out.WithdrawnByUserID = &value
	}
	return out, nil
}

func parseAssignmentInput(input AssignmentInput) (target uuid.UUID, revision uuid.UUID, err error) {
	target, err = canonicalid.Read(input.TargetID)
	if err != nil || (input.TargetKind != "enrolment" && input.TargetKind != "group") {
		return uuid.Nil, uuid.Nil, ErrInvalid
	}
	switch input.VersionPolicy {
	case PolicyFixed:
		revision, err = canonicalid.Read(input.RevisionID)
		if err != nil {
			return uuid.Nil, uuid.Nil, ErrInvalid
		}
	case PolicyFollowApproved:
		if input.RevisionID != "" {
			return uuid.Nil, uuid.Nil, ErrInvalid
		}
	default:
		return uuid.Nil, uuid.Nil, ErrInvalid
	}
	return target, revision, nil
}

// checkedAssignment is an input whose shape and limits have been checked.
type checkedAssignment struct {
	AssignmentInput
	target, revision, prerequisite uuid.UUID
	policy                         updatePolicy
	limits                         Limits
}

func checkAssignment(itemID uuid.UUID, input AssignmentInput) (checkedAssignment, error) {
	target, revision, err := parseAssignmentInput(input)
	if err != nil || itemID == uuid.Nil {
		return checkedAssignment{}, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return checkedAssignment{}, err
	}
	if input.Mode == "" {
		input.Mode = ModeRequired
	}
	prerequisite, err := parseAfter(input.PrerequisiteItemID)
	if err != nil || !validAssignmentPolicy(input, limits) {
		return checkedAssignment{}, ErrInvalid
	}
	return checkedAssignment{AssignmentInput: input, target: target, revision: revision, prerequisite: prerequisite, limits: limits,
		policy: updatePolicy{mode: input.Mode, delayDays: input.ReleaseDelayDays, deadlineDays: input.DeadlineDays}}, nil
}

// validAssignmentPolicy checks the parts of an input that name nothing stored.
func validAssignmentPolicy(input AssignmentInput, limits Limits) bool {
	policy := updatePolicy{mode: input.Mode, delayDays: input.ReleaseDelayDays, deadlineDays: input.DeadlineDays}
	return policy.valid(limits) && (input.MinimumOSVersion == "" || observation.CompareAssignmentVersions(input.MinimumOSVersion, input.MinimumOSVersion, limits) == 0)
}

// SetAssignment records a standing assignment. The same live assignment for
// the same target replays with created false; a different live intent for the
// same target is ErrConflict (withdraw it first). A fixed assignment must
// name an approved revision of the item. Nothing is queued here: Reconcile
// turns assignments into deliveries.
func (s *Service) SetAssignment(ctx context.Context, session auth.Session, itemID uuid.UUID, input AssignmentInput) (Assignment, bool, error) {
	who, err := browserActor(session)
	if err != nil {
		return Assignment{}, false, err
	}
	checked, err := checkAssignment(itemID, input)
	if err != nil {
		return Assignment{}, false, err
	}
	var out Assignment
	created := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if checked.prerequisite != uuid.Nil {
			// Only adding an edge can create a cycle, and the graph read then
			// sees the prior commit. Take the lock before the person's row, as
			// an apply from Git does: the other order deadlocks when one person
			// does both at once.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, PrerequisiteLock); err != nil {
				return err
			}
		}
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		out, created, err = s.setAssignment(ctx, tx, who, now, itemID, checked)
		return err
	})
	if err != nil {
		return Assignment{}, false, err
	}
	return out, created, nil
}

// PrerequisiteLock names the advisory lock that serialises the writers that add
// a prerequisite. Take it before the person's row and any item lock.
const PrerequisiteLock = "brewmdm.catalogue-assignment-prerequisites/v1"

// setAssignment is the one writer of a live assignment. The console must
// withdraw a different one first; an apply replaces it in this transaction.
func (s *Service) setAssignment(ctx context.Context, tx pgx.Tx, who actor, now time.Time, itemID uuid.UUID, input checkedAssignment) (Assignment, bool, error) {
	// The item row serialises assignment changes with approval, promotion and retirement.
	item, err := loadLiveTarget(ctx, tx, itemID, true)
	if err != nil {
		return Assignment{}, false, err
	}
	if item.route != RouteCommand {
		return Assignment{}, false, ErrDeliveryRoute
	}
	var ownerConflict error
	if input.policy.nondefault() {
		ownerConflict = nativeUpdateOwnerConflict(item.target.BundleIdentifier, true)
		if ownerConflict != nil && !errors.Is(ownerConflict, ErrVendorSelfUpdate) {
			return Assignment{}, false, ownerConflict
		}
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT CASE WHEN $2 = 'group' THEN EXISTS(SELECT 1 FROM device_groups WHERE id = $1) ELSE EXISTS(SELECT 1 FROM mdm_enrolments WHERE id = $1) END`, input.target, input.TargetKind).Scan(&exists); err != nil {
		return Assignment{}, false, err
	}
	if !exists {
		return Assignment{}, false, ErrNotFound
	}
	var revisionRef *uuid.UUID
	if input.VersionPolicy == PolicyFixed {
		var approved bool
		// An apply reads an older snapshot, so the row lock refuses a revision
		// that was retired after it.
		err := tx.QueryRow(ctx, `SELECT approved_at IS NOT NULL AND retired_at IS NULL FROM mdm_package_catalogue_revisions WHERE item_id = $1 AND id = $2 FOR SHARE`, itemID, input.revision).Scan(&approved)
		if errors.Is(err, pgx.ErrNoRows) {
			return Assignment{}, false, ErrNotFound
		}
		if err != nil {
			return Assignment{}, false, err
		}
		if !approved {
			return Assignment{}, false, ErrConflict
		}
		revisionRef = &input.revision
	}
	existing, err := scanAssignment(tx.QueryRow(ctx, `SELECT `+assignmentColumns+` FROM mdm_package_catalogue_assignments a
 WHERE a.item_id = $1 AND a.target_kind = $3 AND COALESCE(a.enrolment_id, a.group_id) = $2 AND a.withdrawn_at IS NULL`, itemID, input.target, input.TargetKind))
	if err == nil {
		same := existing.VersionPolicy == input.VersionPolicy && (existing.RevisionID == nil) == (revisionRef == nil) &&
			(existing.RevisionID == nil || *existing.RevisionID == input.revision.String()) &&
			existing.PrerequisiteItemID == input.PrerequisiteItemID && existing.MinimumOSVersion == input.MinimumOSVersion &&
			existing.Mode == input.Mode && existing.ReleaseDelayDays == input.ReleaseDelayDays && existing.DeadlineDays == input.DeadlineDays
		if same {
			return existing, false, nil
		}
		if who.apply == nil {
			// The refusal for an owned assignment names its key in Git.
			if err := refuseCodeOwned(ctx, tx, existing); err != nil {
				return Assignment{}, false, err
			}
			return Assignment{}, false, ErrConflict
		}
		if _, err := s.withdrawAssignment(ctx, tx, who, now, itemID, uuid.MustParse(existing.ID)); err != nil {
			return Assignment{}, false, err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return Assignment{}, false, err
	}
	// Newly reviewed non-feed behaviour does not invalidate a replay of
	// an existing assignment. Only refuse a new conflicting policy here.
	if ownerConflict != nil {
		return Assignment{}, false, ownerConflict
	}
	var live int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id = $1 AND withdrawn_at IS NULL`, itemID).Scan(&live); err != nil {
		return Assignment{}, false, err
	}
	if live >= input.limits.LiveAssignmentsPerItem {
		return Assignment{}, false, ErrAssignmentLimit
	}
	id := uuid.New()
	var enrolment, group *uuid.UUID
	if input.TargetKind == "group" {
		group = &input.target
	} else {
		enrolment = &input.target
	}
	var prerequisiteRef *uuid.UUID
	if input.prerequisite != uuid.Nil {
		// An apply writes several assignments, so it checks them once they all are
		// written.
		if who.apply == nil {
			if err := CheckPrerequisiteTx(ctx, tx, itemID, input.prerequisite); err != nil {
				return Assignment{}, false, err
			}
		}
		prerequisiteRef = &input.prerequisite
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_assignments(id, item_id, target_kind, enrolment_id, group_id, version_policy, revision_id, created_by_user_id, created_at, prerequisite_item_id, minimum_os_version, mode, release_delay_days, deadline_days)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),$12,$13,$14)`, id, itemID, input.TargetKind, enrolment, group, input.VersionPolicy, revisionRef, who.user, now, prerequisiteRef, input.MinimumOSVersion, input.Mode, input.ReleaseDelayDays, input.DeadlineDays); err != nil {
		return Assignment{}, false, mapUnique(err)
	}
	fact := audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueAssignmentSet, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID,
		Assignment: id, TargetKind: input.TargetKind, Target: input.target, VersionPolicy: input.VersionPolicy, At: now}
	if revisionRef != nil {
		fact.Revision = input.revision
	}
	if err := s.append(ctx, tx, fact); err != nil {
		return Assignment{}, false, err
	}
	if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
		return Assignment{}, false, err
	}
	out, err := scanAssignment(tx.QueryRow(ctx, `SELECT `+assignmentColumns+` FROM mdm_package_catalogue_assignments a WHERE a.id = $1`, id))
	if err != nil {
		return Assignment{}, false, err
	}
	return out, true, cataloguewake.Signal(ctx, tx)
}

// WithdrawAssignment records the one withdrawal of a live assignment.
// Withdrawing a withdrawn assignment returns it unchanged. Withdrawal stops
// later reconciliation for that assignment; it neither uninstalls nor recalls
// a delivery already queued.
func (s *Service) WithdrawAssignment(ctx context.Context, session auth.Session, itemID, assignmentID uuid.UUID) (Assignment, error) {
	who, err := browserActor(session)
	if err != nil {
		return Assignment{}, err
	}
	if itemID == uuid.Nil || assignmentID == uuid.Nil {
		return Assignment{}, ErrInvalid
	}
	var out Assignment
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.withdrawAssignment(ctx, tx, who, now, itemID, assignmentID)
		return err
	})
	if err != nil {
		return Assignment{}, err
	}
	return out, nil
}

// withdrawAssignment is the one writer of a withdrawal.
func (s *Service) withdrawAssignment(ctx context.Context, tx pgx.Tx, who actor, now time.Time, itemID, assignmentID uuid.UUID) (Assignment, error) {
	if _, err := loadTarget(ctx, tx, itemID, true); err != nil {
		return Assignment{}, err
	}
	out, err := scanAssignment(tx.QueryRow(ctx, `SELECT `+assignmentColumns+` FROM mdm_package_catalogue_assignments a WHERE a.item_id = $1 AND a.id = $2 FOR UPDATE`, itemID, assignmentID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Assignment{}, ErrNotFound
	}
	if err != nil || out.WithdrawnAt != nil {
		return out, err
	}
	if who.apply == nil {
		if err := refuseCodeOwned(ctx, tx, out); err != nil {
			return Assignment{}, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_assignments SET withdrawn_by_user_id = $2, withdrawn_at = $3 WHERE id = $1`, assignmentID, who.user, now); err != nil {
		return Assignment{}, err
	}
	if err := auth.RecordAgentResource(ctx, tx, assignmentID.String()); err != nil {
		return Assignment{}, err
	}
	if err := s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueAssignmentWithdrawn, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID,
		Assignment: assignmentID, At: now}); err != nil {
		return Assignment{}, err
	}
	out, err = scanAssignment(tx.QueryRow(ctx, `SELECT `+assignmentColumns+` FROM mdm_package_catalogue_assignments a WHERE a.id = $1`, assignmentID))
	if err != nil {
		return Assignment{}, err
	}
	return out, cataloguewake.Signal(ctx, tx)
}

// ReadAssignments lists an item's assignments, live first and newest first,
// at most the published pageItems.
func (s *Service) ReadAssignments(ctx context.Context, session auth.Session, itemID uuid.UUID) (Assignments, error) {
	who, err := browserActor(session)
	if err != nil {
		return Assignments{}, err
	}
	if itemID == uuid.Nil {
		return Assignments{}, ErrInvalid
	}
	pageItems, err := pageBound()
	if err != nil {
		return Assignments{}, err
	}
	out := Assignments{Items: []Assignment{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		if _, err := loadTarget(ctx, tx, itemID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+assignmentColumns+` FROM mdm_package_catalogue_assignments a WHERE a.item_id = $1
 ORDER BY a.withdrawn_at IS NOT NULL, a.created_at DESC, a.id LIMIT $2`, itemID, pageItems+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Assignment, error) { return scanAssignment(row) })
		if err != nil {
			return err
		}
		if len(items) > pageItems {
			items, out.Truncated = items[:pageItems], true
		}
		if err := attachAssignmentOwnership(ctx, tx, items); err != nil {
			return err
		}
		out.Items = append(out.Items, items...)
		return nil
	})
	if err != nil {
		return Assignments{}, err
	}
	return out, nil
}
