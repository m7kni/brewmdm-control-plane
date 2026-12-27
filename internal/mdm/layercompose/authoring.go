package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid   = errors.New("invalid layer authoring request")
	ErrForbidden = errors.New("layer authoring forbidden")
	ErrNotFound  = errors.New("layer assignment not found")
	ErrConflict  = errors.New("layer authoring conflict")
)

// ErrStaleRevision refuses a checked retraction or library pin planned against
// an older revision.
var ErrStaleRevision = fmt.Errorf("%w: stale assignment revision", ErrConflict)

// ErrStalePriorityRevision refuses a checked priority write planned against an
// older priority revision.
var ErrStalePriorityRevision = fmt.Errorf("%w: stale group priority revision", ErrConflict)

// ErrGroupPriorityUnset is the conflict for a group that has no layer priority.
var ErrGroupPriorityUnset = groupPriorityUnsetError{}

// ErrGroupPriorityAlreadySet is returned when restore would overwrite a priority.
var ErrGroupPriorityAlreadySet = fmt.Errorf("group-priority-already-set: %w", ErrConflict)

type groupPriorityUnsetError struct{}

func (groupPriorityUnsetError) Error() string { return "group-priority-unset" }
func (groupPriorityUnsetError) Unwrap() error { return ErrConflict }

type AssignmentInput struct {
	SelectorKind      string      `json:"selectorKind"`
	Platform          *string     `json:"platform,omitempty"`
	ExcludeGroupIDs   []uuid.UUID `json:"excludeGroupIds,omitempty"`
	EnrolmentID       uuid.UUID   `json:"enrolmentId,omitempty"`
	GroupID           uuid.UUID   `json:"groupId,omitempty"`
	DisplayName       string      `json:"displayName"`
	ProfileRaw        []byte      `json:"profileRaw,omitempty"`
	ProfileDocumentID uuid.UUID   `json:"profileDocumentId,omitempty"`
	LibraryProfileID  *uuid.UUID  `json:"libraryProfileId,omitempty"`
	AbsentKeys        []string    `json:"absentKeys,omitempty"`
}
type RevisionInput struct {
	State string `json:"state"`
	// ExpectedRevision checks a retraction or a library pin of an individual
	// group library claim. Zero means that no expected revision is compared.
	ExpectedRevision  int64     `json:"expectedRevision,omitempty"`
	ProfileRaw        []byte    `json:"profileRaw,omitempty"`
	ProfileDocumentID uuid.UUID `json:"profileDocumentId,omitempty"`
	AbsentKeys        []string  `json:"absentKeys,omitempty"`
	// LibraryProfileID re-pins a standing selector to another immutable
	// library revision. The pin is a floor: the selector also serves later
	// revisions of the file, so pinning an earlier revision does not roll back
	// (upload a new revision to roll back). It replaces every other claim
	// field. With ExpectedRevision it instead moves an individual group
	// library claim to exactly that revision, which is never a floor.
	LibraryProfileID *uuid.UUID `json:"libraryProfileId,omitempty"`
}
type AssignmentRevision struct {
	AssignmentID uuid.UUID `json:"assignmentId"`
	Revision     int64     `json:"revision"`
	State        string    `json:"state"`
}
type PriorityRevision struct {
	GroupID          uuid.UUID `json:"groupId"`
	Priority         int       `json:"priority"`
	PriorityRevision int64     `json:"priorityRevision"`
}

// GroupPriority is a group's current layer priority. Priority is nil and
// PriorityRevision zero while the group has none.
type GroupPriority struct {
	GroupID          uuid.UUID `json:"groupId"`
	Priority         *int      `json:"priority"`
	PriorityRevision int64     `json:"priorityRevision"`
	// SetInGit means the priority can only be changed in Git.
	SetInGit bool `json:"setInGit"`
}
type Control struct {
	Paused    bool      `json:"paused"`
	Reason    string    `json:"reason,omitempty"`
	ChangedAt time.Time `json:"changedAt"`
}

type Authoring struct {
	pool      *pgxpool.Pool
	validator *profiles.Validator
	registry  *layering.Registry
	routing   profiles.RoutingConfig
}

func NewAuthoring(pool *pgxpool.Pool, validator *profiles.Validator, registry *layering.Registry, routing ...profiles.RoutingConfig) *Authoring {
	if pool == nil {
		return nil
	}
	var configured profiles.RoutingConfig
	if len(routing) == 1 {
		configured = routing[0]
	}
	return &Authoring{pool: pool, validator: validator, registry: registry, routing: configured}
}

func (a *Authoring) Create(ctx context.Context, session auth.Session, input AssignmentInput, key string) (AssignmentRevision, error) {
	if a == nil || a.pool == nil {
		return AssignmentRevision{}, ErrInvalid
	}
	var result AssignmentRevision
	// A group identity read after its lock must see the preceding writer.
	err := store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var err error
		result, err = a.createTx(ctx, tx, nil, session, input, key)
		return err
	})
	return result, err
}

// CreateTx preserves the ordinary authoring guards while leaving commit and
// rollback to a caller that owns the complete lifecycle target scope.
func (a *Authoring) CreateTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, input AssignmentInput, key string) (AssignmentRevision, error) {
	if scope == nil || input.SelectorKind != "device" {
		return AssignmentRevision{}, ErrInvalid
	}
	if err := scope.Require(tx, []uuid.UUID{input.EnrolmentID}); err != nil {
		return AssignmentRevision{}, err
	}
	return a.createTx(ctx, tx, scope, session, input, key)
}

func (a *Authoring) createTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, input AssignmentInput, key string, accepted ...*mdm.AcceptedCohortAuthority) (AssignmentRevision, error) {
	if tx == nil {
		return AssignmentRevision{}, ErrInvalid
	}
	if a == nil || a.pool == nil || !validKey(key) || !validSelector(input) || !validDisplayName(input.DisplayName) {
		return AssignmentRevision{}, ErrInvalid
	}
	if input.LibraryProfileID != nil {
		if *input.LibraryProfileID == uuid.Nil || (input.SelectorKind != "all-devices" && input.SelectorKind != "group") || len(input.ProfileRaw) != 0 || input.ProfileDocumentID != uuid.Nil || len(input.AbsentKeys) != 0 {
			return AssignmentRevision{}, ErrInvalid
		}
	} else if err := validateClaim(input.ProfileRaw, input.ProfileDocumentID, input.AbsentKeys); err != nil {
		return AssignmentRevision{}, err
	}
	input.ExcludeGroupIDs = canonicalExclusionGroups(input.ExcludeGroupIDs)
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return AssignmentRevision{}, err
	}
	key = agentScopedKey(session, key)
	digest, fingerprint, err := mutationDigests("assignment-create", key, actor, input)
	if err != nil {
		return AssignmentRevision{}, err
	}
	var result AssignmentRevision
	err = func() error {
		if len(accepted) > 0 {
			if len(accepted) != 1 || accepted[0].Require(tx, scope, "profile") != nil {
				return ErrForbidden
			}
		} else {
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
			if err := requireLayerScopeTx(ctx, tx, session, input.SelectorKind, input.EnrolmentID, input.GroupID, input.ExcludeGroupIDs, layerLibraryReads(input.LibraryProfileID)...); err != nil {
				return err
			}
		}
		if err := a.refuseRawFileVaultProfile(input.ProfileRaw); err != nil {
			return err
		}
		if err := authorizeFileVaultClaimTx(ctx, tx, actor, sessionID, input.EnrolmentID, uuid.Nil, input.ProfileDocumentID, input.AbsentKeys, false); err != nil {
			return err
		}
		if input.SelectorKind == "device" && scope == nil {
			if err := lockAuthoringChannel(ctx, tx, input.EnrolmentID); err != nil {
				return err
			}
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		if input.SelectorKind == "all-devices" {
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
		}
		if input.LibraryProfileID != nil {
			if err := requireLibraryRead(ctx, tx, session); err != nil {
				return err
			}
		}
		if err := checkStandingExclusionGroups(ctx, tx, session, input.ExcludeGroupIDs, true); err != nil {
			return err
		}
		replay, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
		if err == nil {
			result = replay
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		switch input.SelectorKind {
		case "device":
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1)`, input.EnrolmentID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
		case "group":
			// Take the assignment's group FK lock before the priority row, in
			// the same order as SetGroupPriority. Like the claim fence, exclude
			// priority changes without blocking Expand's non-key update.
			if err := lockAssignmentGroup(ctx, tx, input.GroupID, input.LibraryProfileID != nil); err != nil {
				return err
			}
			var priority int
			if err := tx.QueryRow(ctx, `SELECT priority FROM mdm_layer_group_priorities WHERE group_id=$1 FOR KEY SHARE`, input.GroupID).Scan(&priority); errors.Is(err, pgx.ErrNoRows) {
				return ErrGroupPriorityUnset
			} else if err != nil {
				return err
			}
		}
		if input.SelectorKind == "all-devices" {
			if err := a.validateStandingRaw(input.ProfileRaw); err != nil {
				return err
			}
		}
		var profileID *uuid.UUID
		if input.LibraryProfileID != nil {
			rawLib, readErr := a.readLayerLibraryProfile(ctx, tx, *input.LibraryProfileID, input.GroupID)
			if readErr != nil {
				return readErr
			}
			if len(accepted) == 0 {
				if err := a.requireLayerLibraryAuthorityTx(ctx, tx, session, *input.LibraryProfileID, rawLib, input.SelectorKind, input.GroupID); err != nil {
					return err
				}
			}
			profileID = input.LibraryProfileID
		} else {
			if len(accepted) == 0 && len(input.ProfileRaw) > 0 && profiles.FromSettingsForm(input.ProfileRaw) {
				if err := a.requireLayerFormRawAuthorityTx(ctx, tx, session, input.ProfileRaw, input.SelectorKind, input.EnrolmentID, input.GroupID, true); err != nil {
					return err
				}
			}
			profileID, err = a.insertProfile(ctx, tx, input.ProfileRaw, input.ProfileDocumentID, input.EnrolmentID, input.GroupID, actor, len(accepted) == 0)
			if err != nil {
				return err
			}
		}
		if input.SelectorKind == "device" {
			if err := guardDeviceIdentity(ctx, tx, input.EnrolmentID, profileID, input.AbsentKeys, uuid.Nil); err != nil {
				return err
			}
		} else if input.SelectorKind == "group" && profileID != nil {
			if err := guardGroupProfileIdentity(ctx, tx, input.GroupID, *profileID, uuid.Nil); err != nil {
				return err
			}
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
		}
		if input.SelectorKind == "all-devices" {
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
		}
		id := uuid.New()
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,group_id,display_name,current_revision,created_by_user_id,created_at,selector_platform) VALUES($1,'profile',$2,$3,$4,$5,1,$6,$7,$8)`, id, input.SelectorKind, nullableUUID(input.EnrolmentID), nullableUUID(input.GroupID), input.DisplayName, actor, now, input.Platform)
		if err != nil {
			return err
		}
		if len(input.ExcludeGroupIDs) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_standing_profile_exclusions(assignment_id,group_id) SELECT $1,unnest($2::uuid[])`, id, input.ExcludeGroupIDs); err != nil {
				return err
			}
		}
		if err := insertAuthoredRevision(ctx, tx, session, id, 1, "claim", profileID, input.AbsentKeys, actor, sessionID, digest, fingerprint, now); err != nil {
			return err
		}
		if err := queueAssignmentExpansion(ctx, tx, input.SelectorKind, nullableUUID(input.EnrolmentID), nullableUUID(input.GroupID), id); err != nil {
			return err
		}
		result = AssignmentRevision{id, 1, "claim"}
		return auth.RecordAgentResource(ctx, tx, id.String())
	}()
	return result, err
}

func (a *Authoring) Revise(ctx context.Context, session auth.Session, id uuid.UUID, input RevisionInput, key string) (AssignmentRevision, error) {
	if a == nil || a.pool == nil {
		return AssignmentRevision{}, ErrInvalid
	}
	var result AssignmentRevision
	err := store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if input.ExpectedRevision == 0 {
			native, err := nativeStandingAssignment(ctx, tx, id)
			if err != nil {
				return err
			}
			if native {
				result, err = a.retractStandingDeclarationTx(ctx, tx, session, id, input, key, true)
				return err
			}
		}
		var err error
		result, err = a.reviseTx(ctx, tx, nil, session, id, input, key)
		return err
	})
	return result, err
}

// ReviseTx preserves the ordinary authoring guards while leaving commit and
// rollback to a caller that owns the complete lifecycle target scope.
func (a *Authoring) ReviseTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, id uuid.UUID, input RevisionInput, key string) (AssignmentRevision, error) {
	if scope == nil || tx == nil {
		return AssignmentRevision{}, ErrInvalid
	}
	var enrolment uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_layer_assignments WHERE id=$1 AND selector_kind='device'`, id).Scan(&enrolment); errors.Is(err, pgx.ErrNoRows) {
		return AssignmentRevision{}, ErrNotFound
	} else if err != nil {
		return AssignmentRevision{}, err
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return AssignmentRevision{}, err
	}
	return a.reviseTx(ctx, tx, scope, session, id, input, key)
}

func (a *Authoring) reviseTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, id uuid.UUID, input RevisionInput, key string, accepted ...*mdm.AcceptedCohortAuthority) (AssignmentRevision, error) {
	return a.reviseClaimTx(ctx, tx, scope, session, id, input, key, true, accepted...)
}

func (a *Authoring) reviseClaimTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, id uuid.UUID, input RevisionInput, key string, recordEffect bool, accepted ...*mdm.AcceptedCohortAuthority) (AssignmentRevision, error) {
	if tx == nil {
		return AssignmentRevision{}, ErrInvalid
	}
	// Only a retraction or a library reference may name an expected revision.
	// Raw and document claims are revised without one.
	if a == nil || a.pool == nil || id == uuid.Nil || !validKey(key) || input.ExpectedRevision < 0 || (input.ExpectedRevision > 0 && input.State != "retracted" && input.LibraryProfileID == nil) {
		return AssignmentRevision{}, ErrInvalid
	}
	checkedPin := input.State == "claim" && input.LibraryProfileID != nil && input.ExpectedRevision > 0
	switch input.State {
	case "retracted":
		if len(input.ProfileRaw) > 0 || input.ProfileDocumentID != uuid.Nil || len(input.AbsentKeys) > 0 || input.LibraryProfileID != nil {
			return AssignmentRevision{}, ErrInvalid
		}
	case "claim":
		if input.LibraryProfileID != nil {
			if *input.LibraryProfileID == uuid.Nil || len(input.ProfileRaw) != 0 || input.ProfileDocumentID != uuid.Nil || len(input.AbsentKeys) != 0 {
				return AssignmentRevision{}, ErrInvalid
			}
		} else if err := validateClaim(input.ProfileRaw, input.ProfileDocumentID, input.AbsentKeys); err != nil {
			return AssignmentRevision{}, err
		}
	default:
		return AssignmentRevision{}, ErrInvalid
	}
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return AssignmentRevision{}, err
	}
	key = agentScopedKey(session, key)
	digest, fingerprint, err := mutationDigests("assignment-revise", key, actor, struct {
		ID    uuid.UUID
		Input RevisionInput
	}{id, input})
	if err != nil {
		return AssignmentRevision{}, err
	}
	var result AssignmentRevision
	err = func() error {
		if len(accepted) > 0 {
			if len(accepted) != 1 || accepted[0].Require(tx, scope, "profile") != nil {
				return ErrForbidden
			}
		} else if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
			return err
		}
		if err := a.refuseRawFileVaultProfile(input.ProfileRaw); err != nil {
			return err
		}
		var prelockEnrolment *uuid.UUID
		var prelockSelector string
		if err := tx.QueryRow(ctx, `SELECT enrolment_id,selector_kind FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='profile'`, id).Scan(&prelockEnrolment, &prelockSelector); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var claimEnrolment uuid.UUID
		if prelockEnrolment != nil {
			claimEnrolment = *prelockEnrolment
		}
		if err := authorizeFileVaultClaimTx(ctx, tx, actor, sessionID, claimEnrolment, id, input.ProfileDocumentID, input.AbsentKeys, input.State == "retracted"); err != nil {
			return err
		}
		if prelockEnrolment != nil && scope == nil {
			if err := lockAuthoringChannel(ctx, tx, *prelockEnrolment); err != nil {
				return err
			}
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		if len(accepted) == 0 {
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
		}
		// A replay must not suggest that an edit made before Git took the
		// assignment still holds.
		if prelockSelector == "group" {
			if err := profiles.RequireMutableGroupPinTx(ctx, tx, id); err != nil {
				return err
			}
		}
		replay, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
		if err == nil {
			result = replay
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if prelockSelector == "group" && len(accepted) == 0 {
			if err := a.lockIncomingGroupIdentifier(ctx, tx, input); err != nil {
				return err
			}
		}
		if checkedPin {
			// As on create, take the group's key lock before the assignment
			// row and refuse a group that has since gained a rule.
			var pinned *uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT group_id FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='profile'`, id).Scan(&pinned); errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			if pinned == nil {
				return ErrInvalid
			}
			if err := lockAssignmentGroup(ctx, tx, *pinned, true); err != nil {
				return err
			}
		}
		var revision int64
		var selector string
		var enrolment, group, workload *uuid.UUID
		err = tx.QueryRow(ctx, `SELECT current_revision,enrolment_id,group_id,cohort_workload_id,selector_kind FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='profile' FOR UPDATE`, id).Scan(&revision, &enrolment, &group, &workload, &selector)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if selector == "group" {
			// Apply and suspension take this same row lock, so the answer holds
			// until this change commits.
			if err := profiles.RequireMutableGroupPinTx(ctx, tx, id); err != nil {
				return err
			}
		}
		if len(accepted) == 0 {
			var targetEnrolment, targetGroup uuid.UUID
			if enrolment != nil {
				targetEnrolment = *enrolment
			}
			if group != nil {
				targetGroup = *group
			}
			if err := requireLayerScopeTx(ctx, tx, session, selector, targetEnrolment, targetGroup, nil, layerLibraryReads(input.LibraryProfileID)...); err != nil {
				return err
			}
		}
		// Only MaterialiseCohortTx supplies accepted authority. It already
		// binds the prior assignment to the same workload and enrolment.
		if len(accepted) == 0 {
			err := profiles.RefusePublishedProfileClaim(ctx, tx, session, workload, enrolment, id, revision, func() error {
				return requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw)
			})
			if err := publishedClaimError(err); err != nil {
				return err
			}
		}
		if input.ExpectedRevision > 0 {
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
			if selector != "group" {
				return ErrInvalid
			}
			if input.ExpectedRevision != revision {
				return ErrStaleRevision
			}
			// Retraction can stop any active group claim. Re-pinning still
			// requires an existing library claim.
			var activeClaim bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM mdm_layer_assignment_revisions r LEFT JOIN mdm_profile_library_revisions l ON l.profile_id=r.profile_id
WHERE r.assignment_id=$1 AND r.revision=$2 AND r.state='claim' AND ($3::boolean OR l.profile_id IS NOT NULL))`, id, revision, input.State == "retracted").Scan(&activeClaim); err != nil {
				return err
			}
			if !activeClaim {
				return ErrConflict
			}
		}
		// Even a historical row authored before reservation cannot be retracted
		// into another winner over BrewMDM's MDM enrolment identity.
		var priorIdentifier *string
		var priorTypes []string
		err = tx.QueryRow(ctx, `SELECT profile.profile_identifier,profile.payload_types FROM mdm_layer_assignment_revisions revision LEFT JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE revision.assignment_id=$1 AND revision.revision=$2`, id, revision).Scan(&priorIdentifier, &priorTypes)
		if err != nil {
			return err
		}
		var priorAbsent []string
		if err := tx.QueryRow(ctx, `SELECT absent_keys FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, id, revision).Scan(&priorAbsent); err != nil {
			return err
		}
		if err := refuseReservedClaim(priorIdentifier, priorTypes, priorAbsent); err != nil {
			return err
		}
		var enrolmentID uuid.UUID
		if enrolment != nil {
			enrolmentID = *enrolment
		}
		if selector == "all-devices" {
			if err := a.validateStandingRaw(input.ProfileRaw); err != nil {
				return err
			}
		}
		var groupID uuid.UUID
		if group != nil {
			groupID = *group
		}
		var profileID *uuid.UUID
		if input.LibraryProfileID != nil {
			// Pin the exact stored library row, as create does. The standing
			// selector serves it to every member. A group claim moves only
			// from the revision its caller read.
			if selector != "all-devices" && (selector != "group" || !checkedPin) {
				return ErrInvalid
			}
			if err := requireLibraryRead(ctx, tx, session); err != nil {
				return err
			}
			var rawLib []byte
			if selector == "group" {
				rawLib, err = a.readLayerLibraryProfile(ctx, tx, *input.LibraryProfileID, groupID)
			} else {
				rawLib, err = a.readStandingLibraryProfile(ctx, tx, *input.LibraryProfileID)
			}
			if err != nil {
				return err
			}
			if len(accepted) == 0 {
				if err := a.requireLayerLibraryAuthorityTx(ctx, tx, session, *input.LibraryProfileID, rawLib, selector, groupID); err != nil {
					return err
				}
			}
			profileID = input.LibraryProfileID
		} else {
			if len(accepted) == 0 && len(input.ProfileRaw) > 0 && profiles.FromSettingsForm(input.ProfileRaw) {
				if err := a.requireLayerFormRawAuthorityTx(ctx, tx, session, input.ProfileRaw, selector, enrolmentID, groupID, false); err != nil {
					return err
				}
			}
			profileID, err = a.insertProfile(ctx, tx, input.ProfileRaw, input.ProfileDocumentID, enrolmentID, groupID, actor, len(accepted) == 0)
			if err != nil {
				return err
			}
		}
		if enrolmentID != uuid.Nil && input.State == "claim" {
			if err := guardDeviceIdentity(ctx, tx, enrolmentID, profileID, input.AbsentKeys, id); err != nil {
				return err
			}
		} else if group != nil && profileID != nil {
			if err := guardGroupProfileIdentity(ctx, tx, *group, *profileID, id); err != nil {
				return err
			}
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if selector == "all-devices" {
			if err := requireClaimAuthor(ctx, tx, session, actor, sessionID, input.ProfileRaw); err != nil {
				return err
			}
		}
		next := revision + 1
		if err := insertAuthoredRevision(ctx, tx, session, id, next, input.State, profileID, input.AbsentKeys, actor, sessionID, digest, fingerprint, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, id, next); err != nil {
			return err
		}
		if err := queueAssignmentExpansion(ctx, tx, selector, enrolment, group, id); err != nil {
			return err
		}
		result = AssignmentRevision{id, next, input.State}
		if recordEffect {
			return auth.RecordAgentResource(ctx, tx, id.String())
		}
		return nil
	}()
	return result, err
}

// publishedClaimError adds this package's conflict to a published claim's refusal.
func publishedClaimError(err error) error {
	if errors.Is(err, profiles.ErrConflict) {
		return errors.Join(ErrConflict, err)
	}
	return err
}

// refuseReservedClaim refuses to replace or retract a stored claim whose
// identity is now reserved.
func refuseReservedClaim(identifier *string, payloadTypes, absent []string) error {
	if identifier != nil && reservedIdentifier(*identifier) || slices.Contains(payloadTypes, "com.apple.mdm") || slices.Contains(payloadTypes, "com.apple.security.scep") || invalidHistoricalAbsentKeys(absent) {
		return ErrInvalid
	}
	return nil
}

// FileVault authority is checked before idempotency replay as well as mutation.
// Generic APIs may revise a linked document, but may not adopt a direct document
// or fabricate an unlinked singleton tombstone.
func authorizeFileVaultClaimTx(ctx context.Context, tx pgx.Tx, actor, session, enrolment, assignment, document uuid.UUID, absent []string, retracted bool) error {
	requested := false
	for _, key := range absent {
		requested = requested || key == "filevault"
	}
	var linked, requestedDocument bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_documents WHERE layer_assignment_id=$1 AND editor_kind='filevault'),EXISTS(SELECT 1 FROM mdm_profile_documents WHERE id=$2 AND editor_kind='filevault')`, nullableUUID(assignment), nullableUUID(document)).Scan(&linked, &requestedDocument); err != nil {
		return err
	}
	if !requested && !linked && !requestedDocument {
		return nil
	}
	if err := requireFileVaultOwnerTx(ctx, tx, actor, session); err != nil {
		return err
	}
	if enrolment == uuid.Nil {
		return ErrInvalid
	}
	if err := lockAuthoringChannel(ctx, tx, enrolment); err != nil {
		return err
	}
	if err := requireFileVaultTargetsTx(ctx, tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if requested && (len(absent) != 1 || !linked) {
		return ErrConflict
	}
	if linked && !requested && !retracted && document == uuid.Nil {
		return ErrInvalid
	}
	var valid bool
	if requested {
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_documents d JOIN mdm_profile_document_revisions r ON r.id=d.current_revision_id WHERE d.layer_assignment_id=$1 AND d.enrolment_id=$2 AND d.editor_kind='filevault' AND r.profile_id IS NULL AND r.canonical_payload->>'mode'='exclude')`, assignment, enrolment).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return ErrConflict
		}
	}
	if requestedDocument {
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_documents WHERE id=$1 AND enrolment_id=$2 AND layer_assignment_id=$3 AND editor_kind='filevault')`, document, enrolment, nullableUUID(assignment)).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return ErrConflict
		}
	}
	return guardFileVaultSingletonTx(ctx, tx, enrolment, assignment)
}

func requireFileVaultOwnerTx(ctx context.Context, tx pgx.Tx, actor, session uuid.UUID) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	// Generic claims and retractions are not settings-form saves.
	id := ""
	if session != uuid.Nil {
		id = session.String()
	}
	err = auth.RequireActorAdministrative(ctx, tx, auth.ReadActor(ctx, actor.String(), id), now, auth.StepUp)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// Preserve the assigned/effective/in-flight union and accepted tombstones.
// The device-channel lock serializes all authoring paths before this check.
func guardFileVaultSingletonTx(ctx context.Context, tx pgx.Tx, enrolment, own uuid.UUID) error {
	return guardFileVaultSingletonsTx(ctx, tx, []uuid.UUID{enrolment}, []uuid.UUID{own})
}

func guardFileVaultSingletonsTx(ctx context.Context, tx pgx.Tx, enrolments, own []uuid.UUID) error {
	var conflict bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM unnest($1::uuid[],$2::uuid[]) AS claim(enrolment_id,own) WHERE
EXISTS(SELECT 1 FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision LEFT JOIN mdm_profiles p ON p.id=r.profile_id WHERE a.enrolment_id=claim.enrolment_id AND a.id<>claim.own AND r.state='claim' AND (r.absent_keys @> ARRAY['filevault']::text[] OR p.payload_types && ARRAY['com.apple.security.FDERecoveryKeyEscrow','com.apple.security.FDERecoveryRedirect','com.apple.MCX.FileVault2']::text[]))
OR EXISTS(SELECT 1 FROM mdm_layer_device_state head JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation WHERE head.enrolment_id=claim.enrolment_id AND entry.canonical_key='filevault' AND entry.source_assignment_id<>claim.own)
OR EXISTS(SELECT 1 FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id IN (a.desired_profile_id,a.effective_profile_id) WHERE a.enrolment_id=claim.enrolment_id AND a.owner='direct' AND p.payload_types && ARRAY['com.apple.security.FDERecoveryKeyEscrow','com.apple.security.FDERecoveryRedirect','com.apple.MCX.FileVault2']::text[])
OR EXISTS(SELECT 1 FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id JOIN mdm_profiles p ON p.id=o.profile_id JOIN mdm_enrolment_queue q ON q.id=o.queue_id WHERE a.enrolment_id=claim.enrolment_id AND a.owner='direct' AND (q.state IN ('queued','in_flight') OR q.id=a.blocking_predecessor_queue_id) AND p.payload_types && ARRAY['com.apple.security.FDERecoveryKeyEscrow','com.apple.security.FDERecoveryRedirect','com.apple.MCX.FileVault2']::text[]))`, enrolments, own).Scan(&conflict)
	if err != nil {
		return err
	}
	if conflict {
		return ErrConflict
	}
	return nil
}

// requireFileVaultTargetsTx refuses unless every enrolment is its Mac's current
// device enrolment and is not a personal one.
func requireFileVaultTargetsTx(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) error {
	var refused bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM unnest($1::uuid[]) AS target(id) WHERE NOT EXISTS(SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=target.id AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type<>'user-enrollment' AND d.operating_system='macOS' AND NOT EXISTS(SELECT 1 FROM mdm_enrolments newer WHERE newer.device_channel_id=e.device_channel_id AND newer.user_channel_id IS NULL AND newer.enabled AND NOT newer.checked_out AND (newer.updated_at,newer.id)>(e.updated_at,e.id))))`, enrolments).Scan(&refused); err != nil {
		return err
	}
	if refused {
		return ErrForbidden
	}
	return nil
}

func lockAuthoringChannel(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return mdm.LockDeviceChannel(ctx, tx, channel)
}

func insertRevision(ctx context.Context, tx pgx.Tx, id uuid.UUID, revision int64, state string, profileID *uuid.UUID, absent []string, actor, session uuid.UUID, digest, fingerprint [32]byte, now time.Time) error {
	if absent == nil {
		absent = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, revision, state, profileID, absent, actor, session, digest[:], fingerprint[:], now)
	return err
}
func readRevisionReceipt(ctx context.Context, tx pgx.Tx, digest, fingerprint [32]byte) (AssignmentRevision, error) {
	var got []byte
	var result AssignmentRevision
	err := tx.QueryRow(ctx, `SELECT assignment_id,revision,state,request_fingerprint FROM mdm_layer_assignment_revisions WHERE idempotency_digest=$1`, digest[:]).Scan(&result.AssignmentID, &result.Revision, &result.State, &got)
	if err != nil {
		return result, err
	}
	if string(got) != string(fingerprint[:]) {
		return result, ErrConflict
	}
	return result, nil
}
func validKey(key string) bool {
	return adminapi.MDMIdempotencyKeyLengthOK(len(key)) && strings.TrimSpace(key) == key
}
func validDisplayName(value string) bool {
	return len(value) > 0 && len(value) <= 1024 && strings.TrimSpace(value) == value
}
func validSelector(input AssignmentInput) bool {
	if len(input.ExcludeGroupIDs) > 0 && (input.SelectorKind != "all-devices" || input.Platform == nil || *input.Platform != "ios" || !validExclusionGroups(input.ExcludeGroupIDs)) {
		return false
	}
	switch input.SelectorKind {
	case "device":
		return input.EnrolmentID != uuid.Nil && input.GroupID == uuid.Nil && input.Platform == nil
	case "group":
		return input.GroupID != uuid.Nil && input.EnrolmentID == uuid.Nil && input.Platform == nil
	case "all-devices":
		return input.EnrolmentID == uuid.Nil && input.GroupID == uuid.Nil && (input.Platform == nil || *input.Platform == "macos" || *input.Platform == "ios")
	default:
		return false
	}
}
func queueAssignmentExpansion(ctx context.Context, tx pgx.Tx, selector string, enrolment, group *uuid.UUID, assignment uuid.UUID) error {
	kind := "assignment"
	if selector == "all-devices" {
		kind = "standing_profile"
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,group_id,assignment_id) VALUES($1,$2,$3,$4)`, kind, enrolment, group, assignment)
	return err
}

func reservedIdentifier(id string) bool {
	return strings.HasPrefix(id, "app.brewmdm.") || strings.HasPrefix(id, "com.brewmdm.layer.") || strings.HasPrefix(id, "com.brewmdm.profile.") || layering.ThirdPartyPatcherIdentifier(id) || layering.AgentTrustIdentifier(id)
}
func validateClaim(raw []byte, documentID uuid.UUID, absent []string) error {
	kinds := 0
	if len(raw) > 0 {
		kinds++
	}
	if documentID != uuid.Nil {
		kinds++
	}
	if len(absent) > 0 {
		kinds++
	}
	if kinds != 1 {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, key := range absent {
		if seen[key] || !validProfileAbsentKey(key) {
			return ErrInvalid
		}
		seen[key] = true
	}
	return nil
}

func validProfileAbsentKey(key string) bool {
	parts := strings.Split(key, "/")
	switch parts[0] {
	case "opaque":
		if len(parts) != 3 || parts[1] != "profile" || !canonicalKeySegment(parts[2]) {
			return false
		}
		identifier, _ := url.PathUnescape(parts[2])
		return !reservedIdentifier(identifier)
	case "filevault":
		return key == "filevault"
	case "pppc":
		if len(parts) != 5 || !canonicalKeySegment(parts[1]) || !canonicalKeySegment(parts[2]) || !canonicalKeySegment(parts[3]) || len(parts[4]) != 64 {
			return false
		}
		for _, c := range parts[4] {
			if c < '0' || c > '9' && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// Stored claims can predate the current authoring validator. Recheck their
// keys before replacing or retracting the claim, including encoded identities.
func invalidHistoricalAbsentKeys(keys []string) bool {
	for _, key := range keys {
		if !validProfileAbsentKey(key) {
			return true
		}
	}
	return false
}

func canonicalKeySegment(encoded string) bool {
	if encoded == "" {
		return false
	}
	decoded, err := url.PathUnescape(encoded)
	if err != nil || decoded == "" || !utf8.ValidString(decoded) || strings.ContainsAny(decoded, "/\\%\x00") {
		return false
	}
	return url.PathEscape(decoded) == encoded
}
func sessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	actor, e1 := canonicalid.Read(session.UserID)
	id, e2 := canonicalid.Read(session.ID)
	if e1 != nil || e2 != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, id, nil
}
func mutationDigests(domain, key string, actor uuid.UUID, request any) ([32]byte, [32]byte, error) {
	raw, err := json.Marshal(struct {
		Actor   uuid.UUID `json:"actor"`
		Request any       `json:"request"`
	}{actor, request})
	if err != nil {
		return [32]byte{}, [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte("brewmdm.layer." + domain + ".key.v1\x00" + key)), sha256.Sum256(raw), nil
}
func requireFresh(ctx context.Context, tx pgx.Tx, actor, session uuid.UUID, capability authz.Capability) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	err = auth.RequireRoutineSessionCapability(ctx, tx, actor, session, now, capability)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

func lockDigest(ctx context.Context, tx pgx.Tx, digest [32]byte) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, hex.EncodeToString(digest[:]))
	return err
}
func nullableUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func guardDeviceIdentity(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, profileID *uuid.UUID, absent []string, exclude uuid.UUID) error {
	identifiers := map[string]struct{}{}
	if profileID != nil {
		var identifier string
		if err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profiles WHERE id=$1`, *profileID).Scan(&identifier); err != nil {
			return err
		}
		identifiers[identifier] = struct{}{}
	}
	for _, key := range absent {
		if !strings.HasPrefix(key, "opaque/profile/") {
			continue
		}
		identifier, err := url.PathUnescape(strings.TrimPrefix(key, "opaque/profile/"))
		if err != nil {
			return ErrInvalid
		}
		identifiers[identifier] = struct{}{}
	}
	ordered := make([]string, 0, len(identifiers))
	for identifier := range identifiers {
		ordered = append(ordered, identifier)
	}
	sort.Strings(ordered)
	for _, identifier := range ordered {
		if err := guardOneDeviceIdentity(ctx, tx, enrolmentID, identifier, exclude); err != nil {
			return err
		}
	}
	return nil
}

func guardOneDeviceIdentity(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, identifier string, exclude uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.layer.device-identity.v1:"+enrolmentID.String()+":"+identifier); err != nil {
		return err
	}
	var collision bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments direct WHERE direct.enrolment_id=$1 AND direct.profile_identifier=$2 AND direct.owner='direct' AND (direct.desired_present OR direct.transition_state<>'absent' OR direct.blocking_predecessor_queue_id IS NOT NULL OR EXISTS (SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.assignment_id=direct.id AND queue.state IN ('queued','in_flight'))))
OR EXISTS(SELECT 1 FROM mdm_layer_assignments assignment JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision LEFT JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE assignment.selector_kind='device' AND assignment.enrolment_id=$1 AND assignment.id<>$3 AND revision.state='claim' AND (profile.profile_identifier=$2 OR revision.absent_keys @> ARRAY[$4]::text[]))`, enrolmentID, identifier, exclude, "opaque/profile/"+url.PathEscape(identifier)).Scan(&collision)
	if err != nil {
		return err
	}
	if collision {
		return ErrConflict
	}
	return nil
}

// lockIncomingGroupIdentifier follows the form writer's lock order. Only
// inspect the immutable source here; repeat all authority and claim checks
// against the locked assignment before writing.
func (a *Authoring) lockIncomingGroupIdentifier(ctx context.Context, tx pgx.Tx, input RevisionInput) error {
	var identifier string
	switch {
	case input.LibraryProfileID != nil:
		err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profiles WHERE id=$1`, *input.LibraryProfileID).Scan(&identifier)
		if errors.Is(err, pgx.ErrNoRows) {
			// Leave a missing source to the authorised library lookup.
			return nil
		}
		if err != nil {
			return err
		}
	case len(input.ProfileRaw) > 0:
		profile, err := a.validator.ValidateForLayer(input.ProfileRaw)
		if err != nil {
			return ErrInvalid
		}
		identifier = profile.ProfileIdentifier
	default:
		return nil
	}
	return profiles.LockLibraryIdentifier(ctx, tx, identifier)
}

func guardGroupProfileIdentity(ctx context.Context, tx pgx.Tx, groupID, profileID, exclude uuid.UUID) error {
	var identifier string
	if err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profiles WHERE id=$1`, profileID).Scan(&identifier); err != nil {
		return err
	}
	err := profiles.GuardGroupProfileIdentityTx(ctx, tx, groupID, identifier, exclude)
	if errors.Is(err, profiles.ErrConflict) {
		return ErrConflict
	}
	return err
}

func (a *Authoring) insertProfile(ctx context.Context, tx pgx.Tx, raw []byte, documentID, enrolmentID, groupID, author uuid.UUID, recordLibrary bool) (*uuid.UUID, error) {
	if documentID != uuid.Nil {
		if enrolmentID == uuid.Nil {
			return nil, ErrInvalid
		}
		var profileID uuid.UUID
		var documentIdentifier, profileIdentifier string
		var payloadTypes []string
		err := tx.QueryRow(ctx, `SELECT revision.profile_id, document.profile_identifier, profile.profile_identifier, profile.payload_types FROM mdm_profile_documents document
JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id
JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE document.id=$1 AND document.enrolment_id=$2`, documentID, enrolmentID).Scan(&profileID, &documentIdentifier, &profileIdentifier, &payloadTypes)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if reservedIdentifier(documentIdentifier) || reservedIdentifier(profileIdentifier) {
			return nil, ErrInvalid
		}
		for _, payloadType := range payloadTypes {
			if payloadType == "com.apple.mdm" || payloadType == "com.apple.security.scep" {
				return nil, ErrInvalid
			}
		}
		return &profileID, nil
	}
	if len(raw) == 0 {
		return nil, nil
	}
	if a.validator == nil {
		return nil, ErrInvalid
	}
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil {
		return nil, ErrInvalid
	}
	if reservedIdentifier(profile.ProfileIdentifier) {
		return nil, ErrInvalid
	}
	// Standing claims have no fixed authoring audience; the worker checks
	// each eligible target. Standalone PPPC never delivers its source UUID.
	if (enrolmentID != uuid.Nil || groupID != uuid.Nil) && (len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != "com.apple.TCC.configuration-profile-policy") {
		reused, err := reusedProfileUUID(ctx, tx, enrolmentID, groupID, profile)
		if err != nil {
			return nil, err
		}
		if reused {
			return nil, profiles.ErrProfileUUIDReused
		}
	}
	id := uuid.New()
	_, err = tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, id, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes)
	if err != nil {
		return nil, err
	}
	if recordLibrary {
		// Authored uploads join the library lineage so they can be replaced
		// from their page; cohort per-target materialisation copies never do.
		if err := profiles.RecordLibraryRevision(ctx, tx, id, author); err != nil {
			return nil, err
		}
	}
	return &id, nil
}

// requireLibraryRead checks the fleet read a library reference needs, in the
// authoring transaction.
func requireLibraryRead(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	return standingReadFailure(auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.OperationsCreate, authz.FleetRead, true))
}

func lockAssignmentGroup(ctx context.Context, tx pgx.Tx, id uuid.UUID, staticOnly bool) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT true FROM device_groups WHERE id=$1 FOR KEY SHARE`, id).Scan(&exists); errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	if staticOnly {
		// Rule writers take FOR UPDATE on the group before saving a rule.
		// Read its kind after that lock wait, in a fresh statement.
		var dynamic bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=$1)`, id).Scan(&dynamic); err != nil {
			return err
		}
		if dynamic {
			return ErrInvalid
		}
	}
	return nil
}

func (a *Authoring) readStandingLibraryProfile(ctx context.Context, tx pgx.Tx, id uuid.UUID) ([]byte, error) {
	return a.readLayerLibraryProfile(ctx, tx, id, uuid.Nil)
}

// A group pin points to a numbered immutable library row, not just any raw
// upload. As with standing templates, device-bound material is refused.
func (a *Authoring) readLayerLibraryProfile(ctx context.Context, tx pgx.Tx, id, group uuid.UUID) ([]byte, error) {
	if a.validator == nil {
		return nil, ErrInvalid
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT p.raw_profile FROM mdm_profiles p WHERE p.id=$1 AND p.source='raw_upload'
AND (NOT $2::boolean OR EXISTS(SELECT 1 FROM mdm_profile_library_revisions r WHERE r.profile_id=p.id))`, id, group != uuid.Nil).Scan(&raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := a.validateStandingRaw(raw); err != nil {
		return nil, err
	}
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil {
		return nil, ErrInvalid
	}
	if group != uuid.Nil {
		if reservedIdentifier(profile.ProfileIdentifier) {
			return nil, ErrInvalid
		}
		if len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != "com.apple.TCC.configuration-profile-policy" {
			reused, err := reusedProfileUUID(ctx, tx, uuid.Nil, group, profile)
			if err != nil {
				return nil, err
			}
			if reused {
				return nil, profiles.ErrProfileUUIDReused
			}
		}
	}
	return raw, nil
}

func (a *Authoring) validateStandingRaw(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	if a.validator == nil {
		return ErrInvalid
	}
	types, err := a.validator.Inspect(raw)
	if err != nil {
		return ErrInvalid
	}
	for _, payload := range types {
		switch payload {
		case "com.apple.security.pkcs1", "com.apple.security.pkcs12", "com.apple.security.scep", "com.apple.mdm", "com.apple.MCX.FileVault2", "com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect":
			return ErrInvalid
		}
	}
	return nil
}

// Raw layer authoring has the same FileVault ownership boundary as Q4 uploads.
// Check it before reading an idempotency receipt, including historical receipts.
func (a *Authoring) refuseRawFileVaultProfile(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	if a.validator == nil {
		return ErrInvalid
	}
	types, err := a.validator.Inspect(raw)
	if err != nil {
		return ErrInvalid
	}
	for _, payloadType := range types {
		switch payloadType {
		case "com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2":
			return ErrInvalid
		}
	}
	return nil
}

func (a *Authoring) SetGroupPriority(ctx context.Context, session auth.Session, groupID uuid.UUID, priority int, key string) (PriorityRevision, error) {
	return a.writeGroupPriority(ctx, session, groupID, priority, key, false, nil)
}

// SetGroupPriorityAt is SetGroupPriority for a caller that read the priority
// first. The write is refused unless the group is still at that priority
// revision. Zero means the group has no priority yet.
func (a *Authoring) SetGroupPriorityAt(ctx context.Context, session auth.Session, groupID uuid.UUID, priority int, expectedRevision int64, key string) (PriorityRevision, error) {
	if expectedRevision < 0 {
		return PriorityRevision{}, ErrInvalid
	}
	return a.writeGroupPriority(ctx, session, groupID, priority, key, false, &expectedRevision)
}

// ReadGroupPriority returns a group's layer priority, or an unset priority for
// an existing group that has none. It uses the assignment read's authority.
func (a *Authoring) ReadGroupPriority(ctx context.Context, session auth.Session, groupID uuid.UUID) (GroupPriority, error) {
	if a == nil || a.pool == nil || groupID == uuid.Nil {
		return GroupPriority{}, ErrInvalid
	}
	result := GroupPriority{GroupID: groupID}
	err := store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return err
		}
		var revision *int64
		err = tx.QueryRow(ctx, `SELECT priority.priority,priority.priority_revision FROM device_groups grp
LEFT JOIN mdm_layer_group_priorities priority ON priority.group_id=grp.id WHERE grp.id=$1`, groupID).Scan(&result.Priority, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revision != nil {
			result.PriorityRevision = *revision
		}
		owner, err := priorityOwner(ctx, tx, groupID)
		result.SetInGit = owner != nil
		return err
	})
	return result, err
}

// RestoreGroupPriority sets an initial priority on an explicitly chosen group.
// It uses the same authorisation, row locks and evaluation trigger as a normal
// edit, but never overwrites an existing priority.
func (a *Authoring) RestoreGroupPriority(ctx context.Context, session auth.Session, groupID uuid.UUID, priority int, key string) (PriorityRevision, error) {
	return a.writeGroupPriority(ctx, session, groupID, priority, key, true, nil)
}

func validateGroupLayerPriority(priority int) error {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	if !limits.AllowsGroupLayerPriority(priority) {
		return ErrInvalid
	}
	return nil
}

// A non-nil expected revision is compared under the priority row lock. An
// exact retry is answered from its receipt before that comparison.
func (a *Authoring) writeGroupPriority(ctx context.Context, session auth.Session, groupID uuid.UUID, priority int, key string, restore bool, expected *int64) (PriorityRevision, error) {
	if a == nil || a.pool == nil || groupID == uuid.Nil || !validKey(key) {
		return PriorityRevision{}, ErrInvalid
	}
	if err := validateGroupLayerPriority(priority); err != nil {
		return PriorityRevision{}, err
	}
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return PriorityRevision{}, err
	}
	domain := "group-priority"
	if restore {
		domain = "restore-group-priority"
	}
	digest, _, err := mutationDigests(domain, agentScopedKey(session, key), actor, struct {
		GroupID  uuid.UUID
		Priority int
	}{groupID, priority})
	if err != nil {
		return PriorityRevision{}, err
	}
	var result PriorityRevision
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireAuthor(ctx, tx, session, actor, sessionID); err != nil {
			return err
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		var previousGroup, previousActor uuid.UUID
		var previousPriority int
		var previousRevision int64
		err := tx.QueryRow(ctx, `SELECT group_id,priority,priority_revision,actor_user_id FROM mdm_layer_group_priority_revisions WHERE idempotency_digest=$1`, digest[:]).Scan(&previousGroup, &previousPriority, &previousRevision, &previousActor)
		if err == nil {
			if previousGroup != groupID || previousPriority != priority || previousActor != actor {
				return ErrConflict
			}
			// The receipt was written over exactly the revision before it, so a
			// retry that expects any other revision is a different request.
			if expected != nil && *expected != previousRevision-1 {
				return ErrConflict
			}
			result = PriorityRevision{previousGroup, previousPriority, previousRevision}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT true FROM device_groups WHERE id=$1 FOR UPDATE`, groupID).Scan(&exists); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if owner, err := priorityOwner(ctx, tx, groupID); err != nil {
			return err
		} else if owner != nil {
			return owner
		}
		var current int64
		// FOR UPDATE, not the UPDATE's implicit FOR NO KEY UPDATE: the
		// composer's claim fence holds FOR KEY SHARE and must exclude this
		// writer (claim_fence.go).
		err = tx.QueryRow(ctx, `SELECT priority_revision FROM mdm_layer_group_priorities WHERE group_id=$1 FOR UPDATE`, groupID).Scan(&current)
		if !errors.Is(err, pgx.ErrNoRows) && err != nil {
			return err
		}
		if restore && err == nil {
			return ErrGroupPriorityAlreadySet
		}
		if expected != nil && *expected != current {
			return ErrStalePriorityRevision
		}
		next := current + 1
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// An agent revision names the exact credential use instead of a browser
		// session, and the use is linked to the group it ordered.
		author := priorityAuthor{user: actor, session: uuid.NullUUID{UUID: sessionID, Valid: session.AgentGrant == nil}, use: session.AgentUseID()}
		if err := saveGroupPriority(ctx, tx, groupID, priority, next, author, digest, now); err != nil {
			return err
		}
		if session.AgentGrant != nil {
			if err := auth.RecordAgentResource(ctx, tx, groupID.String()); err != nil {
				return err
			}
		}
		result = PriorityRevision{groupID, priority, next}
		return nil
	})
	return result, err
}

// priorityAuthor names the person and exactly one of the session or credential
// use a priority revision came from.
type priorityAuthor struct {
	user         uuid.UUID
	session, use uuid.NullUUID
}

// saveGroupPriority writes the priority, its immutable revision and the
// evaluation trigger. The caller holds the group row and has read the current
// revision under the priority row's lock. The lock is taken here again because
// the upsert's own FOR NO KEY UPDATE does not exclude the composer's claim fence
// (claim_fence.go), so this function is safe whoever calls it.
func saveGroupPriority(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, priority int, next int64, author priorityAuthor, digest [32]byte, now time.Time) error {
	if _, err := tx.Exec(ctx, `SELECT FROM mdm_layer_group_priorities WHERE group_id=$1 FOR UPDATE`, groupID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5)
ON CONFLICT (group_id) DO UPDATE SET priority=EXCLUDED.priority,priority_revision=EXCLUDED.priority_revision,assigned_by_user_id=EXCLUDED.assigned_by_user_id,assigned_at=EXCLUDED.assigned_at`, groupID, priority, next, author.user, now); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_group_priority_revisions(group_id,priority_revision,priority,actor_user_id,actor_session_id,agent_use_id,idempotency_digest,assigned_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, groupID, next, priority, author.user, author.session, author.use, digest[:], now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,group_id) VALUES('group_priority',$1)`, groupID)
	return err
}

type RevisionSummary struct {
	Revision              int64      `json:"revision"`
	State                 string     `json:"state"`
	ProfileID             *uuid.UUID `json:"profileId,omitempty"`
	DeclarationRevisionID *uuid.UUID `json:"declarationRevisionId,omitempty"`
	AbsentKeys            []string   `json:"absentKeys,omitempty"`
	CreatedAt             time.Time  `json:"createdAt"`
}
type AssignmentDetail struct {
	ID              uuid.UUID         `json:"assignmentId"`
	AuthoringKind   string            `json:"authoringKind"`
	SelectorKind    string            `json:"selectorKind"`
	Platform        *string           `json:"platform,omitempty"`
	ExcludeGroupIDs []uuid.UUID       `json:"excludeGroupIds,omitempty"`
	EnrolmentID     *uuid.UUID        `json:"enrolmentId,omitempty"`
	GroupID         *uuid.UUID        `json:"groupId,omitempty"`
	DisplayName     string            `json:"displayName"`
	CurrentRevision int64             `json:"currentRevision"`
	Revisions       []RevisionSummary `json:"revisions"`
}

func (a *Authoring) Read(ctx context.Context, session auth.Session, id uuid.UUID) (AssignmentDetail, error) {
	if a == nil || a.pool == nil || id == uuid.Nil {
		return AssignmentDetail{}, ErrInvalid
	}
	var result AssignmentDetail
	// Return the current revision and its history from the same snapshot.
	err := store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, qualified, restricted, err := resolveLayerReadScopeTx(ctx, tx, session, now)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT a.id,a.authoring_kind,a.selector_kind,a.enrolment_id,a.group_id,a.display_name,a.current_revision,a.selector_platform,
 ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=a.id ORDER BY x.group_id)
 FROM mdm_layer_assignments a WHERE a.id=$1`, id).Scan(&result.ID, &result.AuthoringKind, &result.SelectorKind, &result.EnrolmentID, &result.GroupID, &result.DisplayName, &result.CurrentRevision, &result.Platform, &result.ExcludeGroupIDs)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if restricted {
			visible, permittedExclusions, err := layerAssignmentVisibleTx(ctx, tx, actor.Principal.UserID, qualified, result)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
			result.ExcludeGroupIDs = permittedExclusions
		}
		revQuery := `SELECT revision,state,profile_id,declaration_revision_id,absent_keys,created_at FROM mdm_layer_assignment_revisions WHERE assignment_id=$1`
		revArgs := []any{id}
		if restricted {
			revQuery += ` AND revision=$2`
			revArgs = append(revArgs, result.CurrentRevision)
		}
		revQuery += ` ORDER BY revision`
		rows, err := tx.Query(ctx, revQuery, revArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		result.Revisions = []RevisionSummary{}
		for rows.Next() {
			var row RevisionSummary
			if err := rows.Scan(&row.Revision, &row.State, &row.ProfileID, &row.DeclarationRevisionID, &row.AbsentKeys, &row.CreatedAt); err != nil {
				return err
			}
			result.Revisions = append(result.Revisions, row)
		}
		return rows.Err()
	})
	return result, err
}

// MemberDelivery is one device's relationship to a standing group assignment.
// Membership is "member" while the device is in the group's current revision
// and "removed" for a device that the assignment once reached but no longer
// does. State records an exact rejection of the current revision when known,
// otherwise the workflow state of a unit still citing the assignment on that
// device, or "evaluation_pending" when none does.
type MemberDelivery struct {
	EnrolmentID     uuid.UUID               `json:"enrolmentId"`
	DeviceName      *string                 `json:"deviceName"`
	Membership      string                  `json:"membership"`
	State           string                  `json:"state"`
	SelectedRoute   *string                 `json:"selectedRoute"`
	UpdatedAt       *time.Time              `json:"updatedAt"`
	Issue           *profiles.DeliveryIssue `json:"issue,omitempty"`
	RejectionReason string                  `json:"rejectionReason,omitempty"`
}
type MemberPage struct {
	AssignmentID uuid.UUID        `json:"assignmentId"`
	Items        []MemberDelivery `json:"items"`
	NextCursor   *string          `json:"nextCursor"`
}

func encodeMemberCursor(id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id.String()))
}
func decodeMemberCursor(value string) (uuid.UUID, error) {
	if value == "" {
		return uuid.Nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	id, err := canonicalid.Read(string(raw))
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}

// ListMembers pages the current members of a standing group assignment and
// the devices it has since stopped reaching, each with its latest delivery
// state. It uses the assignment read's authority.
func (a *Authoring) ListMembers(ctx context.Context, session auth.Session, id uuid.UUID, cursor string, limit uint64) (MemberPage, error) {
	if a == nil || a.pool == nil || id == uuid.Nil || limit == 0 || limit >= math.MaxInt32 {
		return MemberPage{}, ErrInvalid
	}
	after, err := decodeMemberCursor(cursor)
	if err != nil {
		return MemberPage{}, err
	}
	bound, err := pageBound(limit)
	if err != nil {
		return MemberPage{}, err
	}
	result := MemberPage{AssignmentID: id, Items: []MemberDelivery{}}
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, qualified, restricted, err := resolveLayerReadScopeTx(ctx, tx, session, now)
		if err != nil {
			return err
		}
		var kind string
		var group *uuid.UUID
		var revision int64
		err = tx.QueryRow(ctx, `SELECT selector_kind,group_id,current_revision FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='profile'`, id).Scan(&kind, &group, &revision)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (kind != "group" || group == nil) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if restricted {
			visible, err := groupAssignmentVisibleTx(ctx, tx, actor.Principal.UserID, qualified, *group)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		var hasProfile bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND profile_id IS NOT NULL)`, id).Scan(&hasProfile); err != nil {
			return err
		}
		if !hasProfile {
			return nil
		}
		var scopeUser any
		var scopeQualified any
		if restricted {
			scopeUser = actor.Principal.UserID
			scopeQualified = qualified
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
 SELECT fleet, group_id FROM public.access_rows($10::uuid, $11::uuid[], false, NULL::uuid[]) WHERE $12::boolean
), member_sources AS (
 SELECT enrolment.id AS enrolment_id,endpoint.name AS device_name,true AS from_endpoint
 FROM device_groups grp
 JOIN device_group_memberships membership ON membership.group_id=grp.id AND membership.revision=grp.current_revision
 JOIN managed_endpoints endpoint ON endpoint.id=membership.endpoint_id
 JOIN mdm_agent_device_correlations correlation ON correlation.agent_device_id=membership.endpoint_id AND correlation.status='verified'
 JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=correlation.device_channel_id AND enrolment.enrolment_type='device'
 WHERE grp.id=$1
 UNION ALL
 SELECT enrolment.id,NULL::text,false
 FROM device_groups grp
 JOIN device_group_enrolment_memberships membership ON membership.group_id=grp.id AND membership.revision=grp.current_revision
 JOIN mdm_enrolments enrolment ON enrolment.id=membership.enrolment_id AND enrolment.enrolment_type='device'
 WHERE grp.id=$1
), current_members AS (
 -- A correlation can change before a new group revision is published.
 SELECT DISTINCT ON (enrolment_id) enrolment_id,device_name FROM member_sources
 ORDER BY enrolment_id,from_endpoint DESC
), reached AS (
 -- The newest compiled unit this assignment fed on each device. A PPPC claim
 -- is delivered inside a shared compiled unit, so delivery is resolved
 -- through the unit, not through the imported profile identifier.
 SELECT DISTINCT ON (entry.enrolment_id) entry.enrolment_id,entry.compile_unit
 FROM mdm_layer_generation_entries entry
 WHERE entry.source_assignment_id=$2
 ORDER BY entry.enrolment_id,entry.generation DESC,entry.canonical_key
), roster AS (
 SELECT enrolment_id,device_name,'member' AS membership FROM current_members
 UNION ALL
 SELECT reached.enrolment_id,NULL::text,'removed' FROM reached
  WHERE NOT EXISTS(SELECT 1 FROM current_members current WHERE current.enrolment_id=reached.enrolment_id)
)
SELECT roster.enrolment_id,roster.device_name,roster.membership,delivery.transition_state,delivery.desired_route,delivery.updated_at,
 rejection.reason,rejection.evaluated_at,
 issue.action_id::text,issue.profile_identifier,issue.action,issue.state,issue.failed_command_uuid,issue.status,issue.received_at,issue.raw_payload
FROM roster
LEFT JOIN mdm_layer_device_state head ON head.enrolment_id=roster.enrolment_id
LEFT JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id AND evaluation.enrolment_id=head.enrolment_id
LEFT JOIN LATERAL (
 SELECT claim.reason,evaluation.evaluated_at
 FROM jsonb_to_recordset(evaluation.rejection_claimants) AS claim("assignmentId" uuid,revision bigint,reason text)
 WHERE roster.membership='member' AND evaluation.status='rejected-compile-invalid'
  AND claim."assignmentId"=$2 AND claim.revision=$6 AND claim.reason IN ($7,$8,$9)
 LIMIT 1
) rejection ON true
LEFT JOIN reached ON reached.enrolment_id=roster.enrolment_id
LEFT JOIN mdm_layer_units unit ON unit.enrolment_id=roster.enrolment_id AND unit.compile_unit=reached.compile_unit
-- History establishes reach, not who contributed to the current unit.
-- Unchanged units can retain an older authority generation than the device head.
LEFT JOIN mdm_profile_assignments delivery ON delivery.id=unit.profile_assignment_id
 AND delivery.enrolment_id=unit.enrolment_id AND delivery.owner='layer' AND delivery.layer_generation=unit.authority_generation
 AND EXISTS (
  SELECT 1 FROM mdm_layer_generation_entries contributor
  WHERE contributor.enrolment_id=unit.enrolment_id AND contributor.compile_unit=unit.compile_unit
   AND contributor.generation=unit.authority_generation AND contributor.source_assignment_id=$2
 )
LEFT JOIN LATERAL (
 SELECT * FROM mdm_profile_delivery_issues WHERE $5::boolean AND assignment_id=delivery.id
 ORDER BY CASE state WHEN 'parked' THEN 0 WHEN 'failed' THEN 1 WHEN 'pending' THEN 2 ELSE 3 END,received_at DESC,action_id LIMIT 1
) issue ON true
WHERE roster.enrolment_id>$3
 AND (
   NOT $12::boolean
   OR EXISTS (SELECT 1 FROM access_scope WHERE fleet)
   OR EXISTS (
     SELECT 1 FROM access_scope sc
     JOIN device_groups dg ON dg.id=sc.group_id
     JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision
     WHERE dm.enrolment_id=roster.enrolment_id
   )
   OR EXISTS (
     SELECT 1 FROM mdm_enrolments e
     JOIN mdm_agent_device_correlations corr ON corr.device_channel_id=e.device_channel_id AND corr.status='verified'
     JOIN access_scope sc ON NOT sc.fleet
     JOIN device_groups dg ON dg.id=sc.group_id
     JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision
     WHERE e.id=roster.enrolment_id AND dm.endpoint_id=corr.agent_device_id
   )
 )
ORDER BY roster.enrolment_id LIMIT $4`, *group, id, after, bound, session.ReadGrant == nil, revision, profiles.ProfileUUIDReusedCause, profiles.ProfileInvalidForTargetCause, profiles.InteractiveProfileOverlapCause, scopeUser, scopeQualified, restricted)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item MemberDelivery
			var state *string
			var rejectionReason *string
			var rejectedAt *time.Time
			var issue profiles.OptionalDeliveryIssue
			if err := rows.Scan(issue.ScanAfter(&item.EnrolmentID, &item.DeviceName, &item.Membership, &state, &item.SelectedRoute, &item.UpdatedAt, &rejectionReason, &rejectedAt)...); err != nil {
				return err
			}
			item.State = "evaluation_pending"
			if state != nil {
				item.State = *state
			}
			item.Issue = issue.Value()
			if item.Issue != nil && (item.Issue.State == "parked" || item.Issue.State == "failed") {
				item.State = item.Issue.State
			}
			if rejectionReason != nil {
				item.State, item.RejectionReason = "rejected", *rejectionReason
				item.SelectedRoute, item.Issue, item.UpdatedAt = nil, nil, rejectedAt
			}
			if item.UpdatedAt != nil {
				utc := item.UpdatedAt.UTC()
				item.UpdatedAt = &utc
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if uint64(len(result.Items)) > limit {
			result.Items = result.Items[:limit]
			next := encodeMemberCursor(result.Items[limit-1].EnrolmentID)
			result.NextCursor = &next
		}
		return nil
	})
	return result, err
}

// GroupAssignment is a standing group profile assignment as the profiles page
// lists it.
type GroupAssignment struct {
	AssignmentID    uuid.UUID  `json:"assignmentId"`
	GroupID         uuid.UUID  `json:"groupId"`
	GroupName       string     `json:"groupName"`
	DisplayName     string     `json:"displayName"`
	CurrentRevision int64      `json:"currentRevision"`
	ProfileID       *uuid.UUID `json:"profileId,omitempty"`
	Published       bool       `json:"published"`
	// Ownership is null for an assignment made in the console.
	Ownership *codeownership.Metadata `json:"ownership"`
}
type GroupAssignmentPage struct {
	Items      []GroupAssignment `json:"items"`
	NextCursor *string           `json:"nextCursor"`
}

// ListGroupAssignments pages the standing group profile assignments whose
// current revision is a claim, ordered by assignment id. It uses the
// assignment read's authority.
func (a *Authoring) ListGroupAssignments(ctx context.Context, session auth.Session, cursor string, limit uint64) (GroupAssignmentPage, error) {
	return a.readGroupAssignments(ctx, session, cursor, limit, uuid.Nil)
}

// ReadGroupAssignment applies the same read and target scope as the standing
// list, without requiring a caller to scan every page to open one assignment.
func (a *Authoring) ReadGroupAssignment(ctx context.Context, session auth.Session, filter uuid.UUID) (GroupAssignmentPage, error) {
	if filter == uuid.Nil {
		return GroupAssignmentPage{}, ErrInvalid
	}
	return a.readGroupAssignments(ctx, session, "", 1, filter)
}

func (a *Authoring) readGroupAssignments(ctx context.Context, session auth.Session, cursor string, limit uint64, filter uuid.UUID) (GroupAssignmentPage, error) {
	if a == nil || a.pool == nil || limit == 0 || limit >= math.MaxInt32 {
		return GroupAssignmentPage{}, ErrInvalid
	}
	after, err := decodeMemberCursor(cursor)
	if err != nil {
		return GroupAssignmentPage{}, err
	}
	bound, err := pageBound(limit)
	if err != nil {
		return GroupAssignmentPage{}, err
	}
	result := GroupAssignmentPage{Items: []GroupAssignment{}}
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, qualified, restricted, err := resolveLayerReadScopeTx(ctx, tx, session, now)
		if err != nil {
			return err
		}
		var scopeUser any
		var scopeQualified any
		if restricted {
			scopeUser = actor.Principal.UserID
			scopeQualified = qualified
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
 SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[]) WHERE $5::boolean
)
SELECT assignment.id,assignment.group_id,grp.name,assignment.display_name,assignment.current_revision,
       revision.profile_id,assignment.cohort_workload_id IS NOT NULL
FROM mdm_layer_assignments assignment
JOIN device_groups grp ON grp.id=assignment.group_id
JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision
WHERE assignment.selector_kind='group' AND assignment.authoring_kind='profile' AND revision.state='claim' AND assignment.id>$1
 AND ($6::uuid IS NULL OR assignment.id=$6)
 AND (
   NOT $5::boolean
   OR EXISTS (SELECT 1 FROM access_scope WHERE fleet)
   OR (
     EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id=grp.id)
     AND (
       EXISTS (
         SELECT 1 FROM device_group_enrolment_memberships m
         JOIN mdm_enrolments e ON e.id=m.enrolment_id
         WHERE m.group_id=grp.id AND m.revision=grp.current_revision
           AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
           AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
       )
       OR EXISTS (
         SELECT 1 FROM device_group_memberships m
         JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified'
         JOIN mdm_enrolments e ON e.device_channel_id=corr.device_channel_id
         WHERE m.group_id=grp.id AND m.revision=grp.current_revision
           AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
           AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
       )
     )
   )
 )
ORDER BY assignment.id LIMIT $2`, after, bound, scopeUser, scopeQualified, restricted, nullableUUID(filter))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item GroupAssignment
			if err := rows.Scan(&item.AssignmentID, &item.GroupID, &item.GroupName, &item.DisplayName, &item.CurrentRevision, &item.ProfileID, &item.Published); err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if uint64(len(result.Items)) > limit {
			result.Items = result.Items[:limit]
			next := encodeMemberCursor(result.Items[limit-1].AssignmentID)
			result.NextCursor = &next
		}
		return attachAssignmentOwnership(ctx, tx, result.Items)
	})
	return result, err
}

// pageBound is the row count to fetch for a page: one more than the limit, so
// the extra row says whether another page exists. The limit is checked against
// an explicit bound before it is converted.
func pageBound(limit uint64) (int64, error) {
	if limit == 0 || limit > math.MaxInt32 {
		return 0, ErrInvalid
	}
	return int64(limit) + 1, nil
}

// authorIDs is sessionIDs for the operations an agent grant may author: a grant
// has no session, so its session id is nil and the grant itself is rechecked
// by requireAuthor.
func authorIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.AgentGrant == nil {
		return sessionIDs(session)
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil || session.ID != "" || session.Scope != "" {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, uuid.Nil, nil
}

// agentScopedKey keeps an agent's idempotency keys apart from the issuing
// Owner's browser keys, as the profile adapter does.
func agentScopedKey(session auth.Session, key string) string {
	if session.AgentGrant != nil {
		return session.AgentGrant.TokenID.String() + "\x00" + key
	}
	return key
}

// requireAuthor applies the browser freshness check, or rechecks the live
// grant and its issuing Owner in the caller's transaction.
func requireAuthor(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sessionID uuid.UUID) error {
	if session.AgentGrant == nil {
		return requireFresh(ctx, tx, actor, sessionID, authz.OperationsCreate)
	}
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	return nil
}

// requireClaimAuthor is the authority to write a claim. One that carries a
// custom profile file adds a custom profile as it assigns it and requires a
// fleet-wide Owner or Admin with software.manage. A claim that names a stored
// profile, a shipped benchmark or a recognised settings-form profile uses
// operations.create (with local-item and replace checks under the identifier
// lock).
func requireClaimAuthor(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sessionID uuid.UUID, raw []byte) error {
	if len(raw) == 0 || benchmark.IsShippedProfile(raw) || profiles.FromSettingsForm(raw) {
		return requireAuthor(ctx, tx, session, actor, sessionID)
	}
	err := profiles.RequireCustomProfileAuthority(ctx, tx, session)
	if errors.Is(err, profiles.ErrForbidden) {
		return ErrForbidden
	}
	return err
}

func layerLibraryReads(profileID *uuid.UUID) []authz.Capability {
	if profileID == nil {
		return nil
	}
	return []authz.Capability{authz.FleetRead}
}

func requireLayerScopeTx(ctx context.Context, tx pgx.Tx, session auth.Session, selectorKind string, enrolmentID, groupID uuid.UUID, excludeGroupIDs []uuid.UUID, reads ...authz.Capability) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	capabilities := append([]authz.Capability{authz.OperationsCreate}, reads...)
	if len(excludeGroupIDs) > 0 {
		if selectorKind != "all-devices" {
			return ErrInvalid
		}
		capabilities = append(capabilities, authz.DeviceGroupsRead)
	}
	op := auth.OperationFor("mdm.layer.author", capabilities...)
	require := func(targets ...devicescope.Target) error {
		decision, err := auth.Decide(ctx, tx, actor, op, targets...)
		if err != nil {
			return err
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		return nil
	}
	switch selectorKind {
	case "device":
		return require(devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolmentID})
	case "group":
		err := require(devicescope.Target{Kind: devicescope.TargetGroup, ID: groupID})
		if !errors.Is(err, ErrForbidden) {
			return err
		}
		// Group admission also checks that the group still exists. Only a
		// fleet-wide author may distinguish a missing group from a refusal.
		if err := require(); err != nil {
			return err
		}
		return ErrConflict
	case "all-devices":
		// Exclusions narrow delivery, not authority. First require one fleet
		// assignment covering the complete operation, then check the groups.
		if err := require(); err != nil || len(excludeGroupIDs) == 0 {
			return err
		}
		targets := make([]devicescope.Target, len(excludeGroupIDs))
		for i, excluded := range excludeGroupIDs {
			targets[i] = devicescope.Target{Kind: devicescope.TargetGroup, ID: excluded}
		}
		err := require(targets...)
		if errors.Is(err, ErrForbidden) {
			// Fleet authority is already proved. A missing exclusion is a
			// stale selector, just as in checkStandingExclusionGroups.
			return ErrConflict
		}
		return err
	default:
		return ErrInvalid
	}
}

func (a *Authoring) requireLayerLibraryAuthorityTx(ctx context.Context, tx pgx.Tx, session auth.Session, libraryProfileID uuid.UUID, raw []byte, selectorKind string, groupID uuid.UUID) error {
	if a.validator == nil {
		return ErrInvalid
	}
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil {
		return ErrInvalid
	}
	if err := profiles.LockLibraryIdentifier(ctx, tx, profile.ProfileIdentifier); err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	op := auth.OperationFor("mdm.layer.library.author", authz.OperationsCreate, authz.FleetRead)
	qualified, err := auth.QualifyForList(ctx, tx, actor, op)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return err
	}
	if !restricted {
		return nil
	}
	visible, err := profiles.ProfileVisibleTx(ctx, tx, actor.Principal.UserID, qualified, libraryProfileID)
	if err != nil {
		return err
	}
	if !visible {
		return ErrNotFound
	}
	var proposed []uuid.UUID
	if selectorKind == "group" && groupID != uuid.Nil {
		proposed = []uuid.UUID{groupID}
	}
	return profileAdapterError(profiles.RequireLocalProfileEditAuthorityTx(ctx, tx, session, profile.ProfileIdentifier, proposed, false))
}

func (a *Authoring) requireLayerFormRawAuthorityTx(ctx context.Context, tx pgx.Tx, session auth.Session, raw []byte, selectorKind string, enrolmentID, groupID uuid.UUID, allowNew bool) error {
	if a.validator == nil {
		return ErrInvalid
	}
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil {
		return ErrInvalid
	}
	if err := profiles.RequireReplaceAuthority(ctx, tx, session, profile.ProfileIdentifier); err != nil {
		return profileAdapterError(err)
	}
	switch selectorKind {
	case "device":
		return profileAdapterError(profiles.RequireLocalDeviceProfileEditAuthorityTx(ctx, tx, session, profile.ProfileIdentifier, enrolmentID))
	case "group":
		return profileAdapterError(profiles.RequireLocalProfileEditAuthorityTx(ctx, tx, session, profile.ProfileIdentifier, []uuid.UUID{groupID}, allowNew))
	default:
		return profileAdapterError(profiles.RequireLocalProfileEditAuthorityTx(ctx, tx, session, profile.ProfileIdentifier, nil, false))
	}
}

func resolveLayerReadScopeTx(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) (auth.Actor, []uuid.UUID, bool, error) {
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return auth.Actor{}, nil, false, ErrForbidden
	}
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("mdm.layer.read", authz.OperationsRead))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return auth.Actor{}, nil, false, ErrForbidden
	}
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	return actor, qualified, restricted, nil
}

func groupAssignmentVisibleTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, qualified []uuid.UUID, groupID uuid.UUID) (bool, error) {
	var visible bool
	err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
 SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
)
SELECT EXISTS (SELECT 1 FROM access_scope WHERE fleet)
 OR (
   EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id=$3)
   AND (
     EXISTS (
       SELECT 1 FROM device_groups grp
       JOIN device_group_enrolment_memberships m ON m.group_id=grp.id AND m.revision=grp.current_revision
       JOIN mdm_enrolments e ON e.id=m.enrolment_id
       WHERE grp.id=$3 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
         AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
     )
     OR EXISTS (
       SELECT 1 FROM device_groups grp
       JOIN device_group_memberships m ON m.group_id=grp.id AND m.revision=grp.current_revision
       JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified'
       JOIN mdm_enrolments e ON e.device_channel_id=corr.device_channel_id
       WHERE grp.id=$3 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
         AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
     )
   )
 )`, userID, qualified, groupID).Scan(&visible)
	return visible, err
}

func layerAssignmentVisibleTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, qualified []uuid.UUID, detail AssignmentDetail) (bool, []uuid.UUID, error) {
	switch detail.SelectorKind {
	case "device":
		if detail.EnrolmentID == nil || *detail.EnrolmentID == uuid.Nil {
			return false, nil, nil
		}
		var visible bool
		err := tx.QueryRow(ctx, `SELECT public.access_enrolment($1::uuid, $2::uuid[], false, NULL::uuid[], $3::uuid)`, userID, qualified, *detail.EnrolmentID).Scan(&visible)
		return visible, nil, err
	case "group":
		if detail.GroupID == nil || *detail.GroupID == uuid.Nil {
			return false, nil, nil
		}
		visible, err := groupAssignmentVisibleTx(ctx, tx, userID, qualified, *detail.GroupID)
		return visible, nil, err
	case "all-devices":
		var visible bool
		err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
 SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
), visible_enrolments AS MATERIALIZED (
 SELECT DISTINCT e.id, d.platform
 FROM mdm_enrolments e
 JOIN mdm_devices d USING (device_channel_id)
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
   AND (
     EXISTS (SELECT 1 FROM access_scope WHERE fleet)
     OR EXISTS (
       SELECT 1 FROM access_scope sc
       JOIN device_groups dg ON dg.id=sc.group_id
       JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision
       WHERE dm.enrolment_id=e.id
     )
     OR EXISTS (
       SELECT 1 FROM mdm_agent_device_correlations corr
       JOIN access_scope sc ON NOT sc.fleet
       JOIN device_groups dg ON dg.id=sc.group_id
       JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision
       WHERE corr.device_channel_id=e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id
     )
   )
)
SELECT EXISTS (
 SELECT 1 FROM visible_enrolments ve
 WHERE ve.platform IN ('macos','ios') AND ($3::text IS NULL OR $3::text=ve.platform)
   AND ($3::text IS DISTINCT FROM 'ios' OR NOT mdm_profile_matches_excluded_group(ve.id,
     ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=$4)))
)`, userID, qualified, detail.Platform, detail.ID).Scan(&visible)
		if err != nil || !visible {
			return false, nil, err
		}
		if len(detail.ExcludeGroupIDs) == 0 {
			return true, nil, nil
		}
		rows, err := tx.Query(ctx, `SELECT x.group_id FROM mdm_standing_profile_exclusions x
WHERE x.assignment_id=$1 AND x.group_id IN (SELECT group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[]) WHERE NOT fleet)
ORDER BY x.group_id`, detail.ID, userID, qualified)
		if err != nil {
			return false, nil, err
		}
		filtered, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return true, filtered, err
	default:
		return false, nil, nil
	}
}

// insertAuthoredRevision writes a browser revision with its session, or an
// agent revision with the exact credential use that admitted it.
func insertAuthoredRevision(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, revision int64, state string, profileID *uuid.UUID, absent []string, actor, sessionID uuid.UUID, digest, fingerprint [32]byte, now time.Time) error {
	if session.AgentGrant == nil {
		return insertRevision(ctx, tx, id, revision, state, profileID, absent, actor, sessionID, digest, fingerprint, now)
	}
	if absent == nil {
		absent = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,absent_keys,actor_user_id,agent_use_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, revision, state, profileID, absent, actor, session.AgentGrant.UseID, digest[:], fingerprint[:], now)
	return err
}
