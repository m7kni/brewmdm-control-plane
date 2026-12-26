package profiles

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/standingprofile"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// FormRevisionSettings carries the structured settings authored in the form
// builder. The server validates the payload type and values against Apple's
// generated schema and renders the unsigned configuration profile itself; raw
// profile bytes are never accepted here.
type FormRevisionSettings struct {
	DisplayName  string          `json:"displayName"`
	PayloadType  string          `json:"payloadType"`
	PayloadScope string          `json:"payloadScope,omitempty"`
	Payload      json.RawMessage `json:"payload"`
}

// FormRevisionRequest saves a new revision of a form-shaped library profile or
// copies it into a distinct identifier assigned to the caller's authorised
// named groups.
type FormRevisionRequest struct {
	ExpectedRevision int                  `json:"expectedRevision"`
	Settings         FormRevisionSettings `json:"settings"`
	Reinstall        bool                 `json:"reinstall"`
	GroupIDs         []string             `json:"groupIds"`
	Copy             bool                 `json:"copy"`
}

// FormRevisionResult is the storage receipt for a form-rendered revision or
// local copy.
type FormRevisionResult struct {
	ProfileID         string   `json:"profileId"`
	Revision          int      `json:"revision"`
	ProfileIdentifier string   `json:"profileIdentifier"`
	Reinstall         bool     `json:"reinstall"`
	AssignmentIDs     []string `json:"assignmentIds"`
}

type profileAssignmentSummary struct {
	totalLive    int
	groupIDs     []uuid.UUID
	enrolmentIDs []uuid.UUID
	hasFleetWide bool
	hasDevice    bool
}

// inspectProfileAssignmentsTx reads all current live assignments of identifier
// inside the caller's transaction (which must hold LockLibraryIdentifier).
func inspectProfileAssignmentsTx(ctx context.Context, tx pgx.Tx, identifier string) (profileAssignmentSummary, error) {
	var summary profileAssignmentSummary
	groupSet := make(map[uuid.UUID]struct{})
	enrolmentSet := make(map[uuid.UUID]struct{})

	rows, err := tx.Query(ctx, `SELECT a.selector_kind, a.group_id, a.enrolment_id
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE a.authoring_kind='profile' AND r.state='claim' AND p.profile_identifier=$1`, identifier)
	if err != nil {
		return summary, err
	}
	for rows.Next() {
		var kind string
		var groupID, enrolmentID *uuid.UUID
		if err := rows.Scan(&kind, &groupID, &enrolmentID); err != nil {
			rows.Close()
			return summary, err
		}
		summary.totalLive++
		switch kind {
		case "group":
			if groupID == nil || *groupID == uuid.Nil {
				summary.hasFleetWide = true
			} else {
				groupSet[*groupID] = struct{}{}
			}
		case "device":
			summary.hasDevice = true
			if enrolmentID != nil && *enrolmentID != uuid.Nil {
				enrolmentSet[*enrolmentID] = struct{}{}
			}
		default:
			summary.hasFleetWide = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return summary, err
	}

	directRows, err := tx.Query(ctx, `SELECT enrolment_id FROM mdm_profile_assignments
WHERE owner='direct' AND desired_present AND profile_identifier=$1`, identifier)
	if err != nil {
		return summary, err
	}
	for directRows.Next() {
		var enrolmentID uuid.UUID
		if err := directRows.Scan(&enrolmentID); err != nil {
			directRows.Close()
			return summary, err
		}
		summary.totalLive++
		summary.hasDevice = true
		enrolmentSet[enrolmentID] = struct{}{}
	}
	directRows.Close()
	if err := directRows.Err(); err != nil {
		return summary, err
	}

	cohortRows, err := tx.Query(ctx, `SELECT r.body
FROM mdm_cohort_desired_heads h
JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id AND r.kind='profile'
JOIN mdm_profiles p ON p.id::text=r.body #>> '{proposal,sourceId}'
WHERE p.profile_identifier=$1
  AND NOT EXISTS (SELECT 1 FROM mdm_configuration_withdrawal_receipts w WHERE w.publication_id=h.publication_id)`, identifier)
	if err != nil {
		return summary, err
	}
	for cohortRows.Next() {
		var raw []byte
		if err := cohortRows.Scan(&raw); err != nil {
			cohortRows.Close()
			return summary, err
		}
		summary.totalLive++
		var body struct {
			Proposal struct {
				IncludeGroups []string `json:"includeGroups"`
				ExcludeGroups []string `json:"excludeGroups"`
			} `json:"proposal"`
		}
		if json.Unmarshal(raw, &body) != nil || len(body.Proposal.IncludeGroups) == 0 {
			summary.hasFleetWide = true
			continue
		}
		for _, g := range body.Proposal.IncludeGroups {
			id, err := canonicalid.Read(g)
			if err != nil {
				summary.hasFleetWide = true
			} else {
				groupSet[id] = struct{}{}
			}
		}
		for _, g := range body.Proposal.ExcludeGroups {
			id, err := canonicalid.Read(g)
			if err != nil {
				summary.hasFleetWide = true
			} else {
				groupSet[id] = struct{}{}
			}
		}
	}
	cohortRows.Close()
	if err := cohortRows.Err(); err != nil {
		return summary, err
	}

	for id := range groupSet {
		summary.groupIDs = append(summary.groupIDs, id)
	}
	slices.SortFunc(summary.groupIDs, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	for id := range enrolmentSet {
		summary.enrolmentIDs = append(summary.enrolmentIDs, id)
	}
	slices.SortFunc(summary.enrolmentIDs, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return summary, nil
}

// RequireLocalProfileEditAuthorityTx enforces the local item rule under
// LockLibraryIdentifier: a limited caller may edit an existing library item
// only when at least one live assignment exists and every current and proposed
// assignment targets a named group covered by a complete operations.create
// role assignment. When allowNew is true and no live assignment exists yet,
// every proposed named group must still be covered. Shared, unassigned,
// device-targeted and fleet-wide items require fleet-wide operations.create.
func RequireLocalProfileEditAuthorityTx(ctx context.Context, tx pgx.Tx, session auth.Session, identifier string, proposedGroups []uuid.UUID, allowNew bool) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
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
	op := auth.OperationFor("mdm.profiles.local-edit", authz.OperationsCreate)
	fleetDecision, err := auth.Decide(ctx, tx, actor, op)
	if err != nil {
		return err
	}
	if fleetDecision.Result == auth.Permit {
		return nil
	}
	summary, err := inspectProfileAssignmentsTx(ctx, tx, identifier)
	if err != nil {
		return err
	}
	if summary.totalLive == 0 {
		if !allowNew {
			return ErrForbidden
		}
	} else if summary.hasFleetWide || summary.hasDevice {
		return ErrForbidden
	}
	groupSet := make(map[uuid.UUID]struct{}, len(summary.groupIDs)+len(proposedGroups))
	for _, g := range summary.groupIDs {
		groupSet[g] = struct{}{}
	}
	for _, g := range proposedGroups {
		if g == uuid.Nil {
			return ErrForbidden
		}
		groupSet[g] = struct{}{}
	}
	if len(groupSet) == 0 {
		return ErrForbidden
	}
	targets := make([]devicescope.Target, 0, len(groupSet))
	for g := range groupSet {
		targets = append(targets, devicescope.Target{Kind: devicescope.TargetGroup, ID: g})
	}
	slices.SortFunc(targets, func(a, b devicescope.Target) int { return slices.Compare(a.ID[:], b.ID[:]) })
	decision, err := auth.Decide(ctx, tx, actor, op, targets...)
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

// RequireLocalDeviceProfileEditAuthorityTx checks a direct or device-editor
// save on enrolment under LockLibraryIdentifier: a limited caller must cover
// the target enrolment and any existing live assignments of the same
// identifier (and may never overwrite a shared fleet-wide or uncovered-group
// library profile through a device save).
func RequireLocalDeviceProfileEditAuthorityTx(ctx context.Context, tx pgx.Tx, session auth.Session, identifier string, enrolment uuid.UUID) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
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
	op := auth.OperationFor("mdm.profiles.device-edit", authz.OperationsCreate)
	fleetDecision, err := auth.Decide(ctx, tx, actor, op)
	if err != nil {
		return err
	}
	if fleetDecision.Result == auth.Permit {
		return nil
	}
	summary, err := inspectProfileAssignmentsTx(ctx, tx, identifier)
	if err != nil {
		return err
	}
	if summary.hasFleetWide {
		return ErrForbidden
	}
	targets := make([]devicescope.Target, 0, 1+len(summary.groupIDs)+len(summary.enrolmentIDs))
	targets = append(targets, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	for _, g := range summary.groupIDs {
		targets = append(targets, devicescope.Target{Kind: devicescope.TargetGroup, ID: g})
	}
	for _, e := range summary.enrolmentIDs {
		if e != enrolment {
			targets = append(targets, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: e})
		}
	}
	decision, err := auth.Decide(ctx, tx, actor, op, targets...)
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

// ProfileVisibleTx reports whether profileID is assigned to at least one
// enrolment visible to (userID, qualified) through a live direct, layer or
// cohort assignment. Callers must only invoke this when AccessRestricted is
// true.
func ProfileVisibleTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, qualified []uuid.UUID, profileID uuid.UUID) (bool, error) {
	if userID == uuid.Nil || len(qualified) == 0 || profileID == uuid.Nil {
		return false, nil
	}
	macExclusions, iosExclusions := standingprofile.PayloadExclusions()
	var visible bool
	err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
  SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
), visible_enrolments AS MATERIALIZED (
  SELECT DISTINCT e.id, e.device_channel_id, d.platform, d.authentication_generation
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
  SELECT 1 FROM mdm_profile_assignments a
  JOIN visible_enrolments ve ON ve.id=a.enrolment_id
  WHERE a.owner='direct' AND a.desired_present AND a.desired_profile_id=$3
) OR EXISTS (
  SELECT 1 FROM mdm_layer_assignments a
  JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
  JOIN visible_enrolments ve ON ve.id=a.enrolment_id
  WHERE a.authoring_kind='profile' AND a.selector_kind='device' AND r.state='claim' AND r.profile_id=$3
) OR EXISTS (
  SELECT 1 FROM mdm_layer_assignments a
  JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
  JOIN device_groups g ON g.id=a.group_id
  WHERE a.authoring_kind='profile' AND a.selector_kind='group' AND r.state='claim' AND r.profile_id=$3
    AND (
      EXISTS (
        SELECT 1 FROM device_group_enrolment_memberships m
        JOIN visible_enrolments ve ON ve.id=m.enrolment_id
        WHERE m.group_id=g.id AND m.revision=g.current_revision
      )
      OR EXISTS (
        SELECT 1 FROM device_group_memberships m
        JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified'
        JOIN visible_enrolments ve ON ve.device_channel_id=corr.device_channel_id
        WHERE m.group_id=g.id AND m.revision=g.current_revision
      )
    )
) OR EXISTS (
  SELECT 1 FROM mdm_layer_assignments a
  JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
  JOIN visible_enrolments ve ON ve.platform IN ('macos','ios') AND (a.selector_platform IS NULL OR a.selector_platform=ve.platform)
  CROSS JOIN LATERAL (SELECT r.profile_id, ve.id AS enrolment_id) pin
  LEFT JOIN LATERAL (`+standingprofile.EffectiveRevisionSQL+`) selected ON true
  JOIN mdm_profiles body ON body.id=COALESCE(selected.profile_id, r.profile_id)
  WHERE a.authoring_kind='profile' AND a.selector_kind='all-devices' AND r.state='claim'
    AND body.id=$3
    AND NOT (body.payload_types && COALESCE(CASE ve.platform WHEN 'macos' THEN $4::text[] ELSE $5::text[] END, ARRAY[]::text[]))
    AND (a.selector_platform IS DISTINCT FROM 'ios' OR NOT mdm_profile_matches_excluded_group(ve.id,
      ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=a.id)))
) OR EXISTS (
  SELECT 1 FROM mdm_cohort_target_heads t
  JOIN visible_enrolments ve ON ve.id=t.enrolment_id AND ve.authentication_generation=t.authentication_generation
  JOIN mdm_cohort_desired_revisions rev ON rev.id=t.effective_revision_id
  WHERE t.desired_present AND rev.body #>> '{proposal,kind}'='profile'
    AND (rev.body #>> '{proposal,sourceId}')::uuid=$3
)`, userID, qualified, profileID, macExclusions, iosExclusions).Scan(&visible)
	return visible, err
}

// DocumentVisibleTx reports whether a saved editor document has a live
// assignment reaching at least one enrolment visible to (userID, qualified).
func DocumentVisibleTx(ctx context.Context, tx pgx.Tx, userID uuid.UUID, qualified []uuid.UUID, documentID uuid.UUID) (bool, error) {
	if userID == uuid.Nil || len(qualified) == 0 || documentID == uuid.Nil {
		return false, nil
	}
	var visible bool
	err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
  SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
), visible_enrolments AS MATERIALIZED (
  SELECT DISTINCT e.id, e.device_channel_id
  FROM mdm_enrolments e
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
  SELECT 1 FROM mdm_profile_documents d
  LEFT JOIN mdm_profile_document_revisions cur ON cur.id=d.current_revision_id
  WHERE d.id=$3 AND d.enrolment_id IN (SELECT id FROM visible_enrolments) AND (
    (d.assignment_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM mdm_profile_assignments a
      JOIN visible_enrolments ve ON ve.id=a.enrolment_id
      WHERE a.id=d.assignment_id AND a.desired_present AND a.desired_profile_id=cur.profile_id
    ))
    OR (d.layer_assignment_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM mdm_layer_assignments la
      JOIN mdm_layer_assignment_revisions lr ON lr.assignment_id=la.id AND lr.revision=la.current_revision
      WHERE la.id=d.layer_assignment_id AND lr.state='claim' AND lr.profile_id IS NOT DISTINCT FROM cur.profile_id AND (
        (la.selector_kind='device' AND EXISTS (SELECT 1 FROM visible_enrolments ve WHERE ve.id=la.enrolment_id))
        OR (la.selector_kind='group' AND EXISTS (
          SELECT 1 FROM device_groups g
          WHERE g.id=la.group_id AND (
            EXISTS (SELECT 1 FROM device_group_enrolment_memberships m JOIN visible_enrolments ve ON ve.id=m.enrolment_id WHERE m.group_id=g.id AND m.revision=g.current_revision)
            OR EXISTS (SELECT 1 FROM device_group_memberships m JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified' JOIN visible_enrolments ve ON ve.device_channel_id=corr.device_channel_id WHERE m.group_id=g.id AND m.revision=g.current_revision)
          )
        ))
      )
    ))
    OR (cur.profile_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM mdm_layer_assignments la
      JOIN mdm_layer_assignment_revisions lr ON lr.assignment_id=la.id AND lr.revision=la.current_revision
      WHERE la.authoring_kind='profile' AND lr.state='claim' AND lr.profile_id=cur.profile_id AND (
        (la.selector_kind='device' AND EXISTS (SELECT 1 FROM visible_enrolments ve WHERE ve.id=la.enrolment_id))
        OR (la.selector_kind='group' AND EXISTS (
          SELECT 1 FROM device_groups g
          WHERE g.id=la.group_id AND (
            EXISTS (SELECT 1 FROM device_group_enrolment_memberships m JOIN visible_enrolments ve ON ve.id=m.enrolment_id WHERE m.group_id=g.id AND m.revision=g.current_revision)
            OR EXISTS (SELECT 1 FROM device_group_memberships m JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified' JOIN visible_enrolments ve ON ve.device_channel_id=corr.device_channel_id WHERE m.group_id=g.id AND m.revision=g.current_revision)
          )
        ))
      )
    ))
  )
)`, userID, qualified, documentID).Scan(&visible)
	return visible, err
}

// SaveFormRevision validates and renders structured settings on the server and
// stores either a new library revision of libraryProfileID (copy=false) or a
// new distinct library item assigned to the caller's authorised named groups
// (copy=true). No raw profile file is accepted.
func (service *Service) SaveFormRevision(ctx context.Context, session auth.Session, libraryProfileID string, request FormRevisionRequest, idempotencyKey string) (FormRevisionResult, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || store == nil || store.pool == nil || service.validator == nil || !adminapi.MDMIdempotencyKeyLengthOK(len(idempotencyKey)) {
		return FormRevisionResult{}, ErrInvalidDelivery
	}
	sourceID, err := canonicalid.Read(libraryProfileID)
	if err != nil {
		return FormRevisionResult{}, ErrInvalidDelivery
	}
	if !request.Copy && request.ExpectedRevision < 1 {
		return FormRevisionResult{}, ErrInvalidDelivery
	}
	if request.ExpectedRevision < 0 {
		return FormRevisionResult{}, ErrInvalidDelivery
	}
	groupIDs, err := parseDistinctGroupIDs(request.GroupIDs)
	if err != nil {
		return FormRevisionResult{}, ErrInvalidDelivery
	}
	if request.Copy && len(groupIDs) == 0 {
		return FormRevisionResult{}, ErrInvalidDelivery
	}
	if err := validateFormRevisionSettings(request.Settings); err != nil {
		return FormRevisionResult{}, err
	}
	actorID, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return FormRevisionResult{}, ErrForbidden
	}

	// Keep the existing per-mode row IDs, but a key belongs to the route,
	// not the mode. The source identifier lock serialises both modes.
	keyDigest := func(mode string) [32]byte {
		return profileDeliveryDigest("brewmdm.mdm-library-profile-form-revision/v1", []byte(session.UserID+"\x00"+sourceID.String()+"\x00"+mode+"\x00"+libraryOperationKey(session, idempotencyKey)))
	}
	digest, other := keyDigest("revise"), keyDigest("copy")
	if request.Copy {
		digest, other = other, digest
	}
	reinstall := request.Copy || request.Reinstall
	newProfileID := uuid.NewSHA1(uuid.NameSpaceOID, digest[:])
	otherModeID := uuid.NewSHA1(uuid.NameSpaceOID, other[:])
	profileUUID := uuid.NewSHA1(newProfileID, []byte("profile"))
	payloadUUID := uuid.NewSHA1(newProfileID, []byte("payload"))

	requireOpsCreate := func(tx pgx.Tx) error {
		if session.AgentGrant != nil {
			err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		return requireBrowserCapability(ctx, tx, session, func(userID, sid uuid.UUID, now time.Time) error {
			return auth.RequireRoutineRawProfileSession(ctx, tx, userID, sid, now)
		})
	}

	var result FormRevisionResult
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireOpsCreate(tx); err != nil {
			return err
		}
		var sourceIdentifier string
		if err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profile_library_revisions WHERE profile_id=$1`, sourceID).Scan(&sourceIdentifier); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := lockProfileDigest(ctx, tx, digest); err != nil {
			return err
		}
		if err := LockLibraryIdentifier(ctx, tx, sourceIdentifier); err != nil {
			return err
		}
		if err := requireOpsCreate(tx); err != nil {
			return err
		}

		// Determine caller scope once under the identifier lock.
		now, err := storepkg.DatabaseNow(ctx, tx)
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
		op := auth.OperationFor("mdm.profiles.form-revision", authz.OperationsCreate)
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

		// Preserve import restrictions: a custom original profile requires
		// Owner or Admin with software.manage even for a copy.
		var newestRaw []byte
		var currentRevision int
		var currentDigest []byte
		if err := tx.QueryRow(ctx, `SELECT r.revision, p.raw_profile, p.raw_sha256
FROM mdm_profile_library_revisions r
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE r.profile_identifier=$1
ORDER BY r.revision DESC LIMIT 1`, sourceIdentifier).Scan(&currentRevision, &newestRaw, &currentDigest); err != nil {
			return err
		}
		if !FromSettingsForm(newestRaw) {
			if err := RequireCustomProfileAuthority(ctx, tx, session); err != nil {
				return err
			}
		}

		targetIdentifier := sourceIdentifier
		if request.Copy {
			targetIdentifier = derivedCopyIdentifier(sourceIdentifier, newProfileID)
		}
		profile, err := renderSettingsFormProfile(service.validator, targetIdentifier, request.Settings, profileUUID, payloadUUID)
		if err != nil {
			return err
		}

		// Reapply current authority before reading a receipt. A prior success
		// is not a grant to see a source or edit a now-shared item.
		var targetExists bool
		if request.Copy {
			if err := LockLibraryIdentifier(ctx, tx, targetIdentifier); err != nil {
				return err
			}
			if err := requireOpsCreate(tx); err != nil {
				return err
			}
			if restricted {
				visible, err := ProfileVisibleTx(ctx, tx, actor.Principal.UserID, qualified, sourceID)
				if err != nil {
					return err
				}
				if !visible {
					return ErrNotFound
				}
			}
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_identifier=$1)`, targetIdentifier).Scan(&targetExists); err != nil {
				return err
			}
		}
		if err := RequireLocalProfileEditAuthorityTx(ctx, tx, session, targetIdentifier, groupIDs, request.Copy && !targetExists); err != nil {
			return err
		}
		var archived bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_identifier IN ($1,$2) AND archived_at IS NOT NULL)`, sourceIdentifier, targetIdentifier).Scan(&archived); err != nil {
			return err
		}
		if archived {
			return ErrConflict
		}
		intent, err := json.Marshal(struct {
			Source           uuid.UUID
			ExpectedRevision int
			Copy, Reinstall  bool
			Groups           []uuid.UUID
			Rendered         [32]byte
		}{sourceID, request.ExpectedRevision, request.Copy, request.Reinstall, groupIDs, profile.RawSHA256})
		if err != nil {
			return err
		}
		receipt := formGroupReceipt{digest: digest, fingerprint: profileDeliveryDigest("brewmdm.mdm-library-profile-form-revision-group-fp/v2", intent)}
		var existingRaw []byte
		var existingIdentifier string
		var existingRevision int
		var existingReinstall bool
		replayErr := tx.QueryRow(ctx, `SELECT p.raw_profile, p.profile_identifier, r.revision, r.reinstall
FROM mdm_profiles p
JOIN mdm_profile_library_revisions r ON r.profile_id=p.id
WHERE p.id IN ($1,$2) ORDER BY p.id=$1 LIMIT 1`, newProfileID, otherModeID).Scan(&existingRaw, &existingIdentifier, &existingRevision, &existingReinstall)
		if replayErr == nil {
			// A revision without group writes has no layer receipt. Its immutable
			// revision number records the expected predecessor exactly.
			if !bytes.Equal(existingRaw, profile.Raw) || existingIdentifier != targetIdentifier || existingReinstall != reinstall || (!request.Copy && request.ExpectedRevision != existingRevision-1) {
				return ErrConflict
			}
			assignmentIDs, err := receipt.readAssignmentsTx(ctx, tx, newProfileID, groupIDs)
			if err != nil {
				return err
			}
			result = FormRevisionResult{
				ProfileID:         newProfileID.String(),
				Revision:          existingRevision,
				ProfileIdentifier: existingIdentifier,
				Reinstall:         existingReinstall,
				AssignmentIDs:     assignmentIDs,
			}
			return requireOpsCreate(tx)
		}
		if !errors.Is(replayErr, pgx.ErrNoRows) {
			return replayErr
		}

		if request.Copy {
			if targetExists {
				return ErrConflict
			}
			if err := lockStaticGroupsForFormRevisionTx(ctx, tx, groupIDs); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id)
VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload',$8)`, newProfileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes, actorID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)
VALUES($1,$2,1,$3,$4)`, newProfileID, targetIdentifier, reinstall, actorID); err != nil {
				return err
			}
			assignmentIDs, err := upsertFormRevisionGroupAssignmentsTx(ctx, tx, session, actorID, sessionID, newProfileID, targetIdentifier, profile.DisplayName, groupIDs, now, receipt)
			if err != nil {
				return err
			}
			result = FormRevisionResult{
				ProfileID:         newProfileID.String(),
				Revision:          1,
				ProfileIdentifier: targetIdentifier,
				Reinstall:         reinstall,
				AssignmentIDs:     assignmentIDs,
			}
			return auth.RecordAgentResource(ctx, tx, newProfileID.String())
		}

		if currentRevision != request.ExpectedRevision || bytes.Equal(currentDigest, profile.RawSHA256[:]) {
			return ErrConflict
		}
		var reused bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_identifier=$1 AND profile_uuid=$2 AND raw_sha256<>$3)`, sourceIdentifier, profile.ProfileUUID, profile.RawSHA256[:]).Scan(&reused); err != nil {
			return err
		}
		if reused {
			return ErrProfileUUIDReused
		}
		if len(groupIDs) > 0 {
			if err := lockStaticGroupsForFormRevisionTx(ctx, tx, groupIDs); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id)
VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload',$8)`, newProfileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes, actorID); err != nil {
			return err
		}
		nextRevision := currentRevision + 1
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)
VALUES($1,$2,$3,$4,$5)`, newProfileID, sourceIdentifier, nextRevision, request.Reinstall, actorID); err != nil {
			return err
		}
		assignmentIDs, err := upsertFormRevisionGroupAssignmentsTx(ctx, tx, session, actorID, sessionID, newProfileID, sourceIdentifier, profile.DisplayName, groupIDs, now, receipt)
		if err != nil {
			return err
		}
		if request.Reinstall {
			if _, err := tx.Exec(ctx, `UPDATE mdm_layer_device_state SET dirty_seq=dirty_seq+1,updated_at=clock_timestamp()
WHERE enrolment_id IN (SELECT state.enrolment_id FROM mdm_layer_device_state state
 WHERE state.enrolment_id IN (SELECT unit.enrolment_id FROM mdm_layer_units unit
  JOIN mdm_profile_library_revisions held ON held.profile_id=unit.profile_id WHERE held.profile_identifier=$1)
 ORDER BY state.enrolment_id FOR UPDATE)`, sourceIdentifier); err != nil {
				return err
			}
		}
		result = FormRevisionResult{
			ProfileID:         newProfileID.String(),
			Revision:          nextRevision,
			ProfileIdentifier: sourceIdentifier,
			Reinstall:         request.Reinstall,
			AssignmentIDs:     assignmentIDs,
		}
		return auth.RecordAgentResource(ctx, tx, newProfileID.String())
	})
	if err != nil {
		return FormRevisionResult{}, err
	}
	return result, nil
}

func parseDistinctGroupIDs(raw []string) ([]uuid.UUID, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	ids := make([]uuid.UUID, 0, len(raw))
	seen := make(map[uuid.UUID]struct{}, len(raw))
	for _, value := range raw {
		id, err := canonicalid.Read(value)
		if err != nil {
			return nil, ErrInvalidDelivery
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, ErrInvalidDelivery
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return ids, nil
}

func derivedCopyIdentifier(base string, copyID uuid.UUID) string {
	suffix := ".copy." + hex.EncodeToString(copyID[:6])
	if len(base)+len(suffix) <= maxPayloadIdentifierBytes {
		return base + suffix
	}
	trimmed := base[:maxPayloadIdentifierBytes-len(suffix)]
	trimmed = strings.TrimRight(trimmed, ".")
	if trimmed == "" {
		return "com.brewmdm.copy." + copyID.String()
	}
	return trimmed + suffix
}

func lockStaticGroupsForFormRevisionTx(ctx context.Context, tx pgx.Tx, groupIDs []uuid.UUID) error {
	for _, groupID := range groupIDs {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT true FROM device_groups WHERE id=$1 FOR KEY SHARE`, groupID).Scan(&exists); errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		} else if err != nil {
			return err
		}
		var dynamic bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=$1)`, groupID).Scan(&dynamic); err != nil {
			return err
		}
		if dynamic {
			return ErrInvalidDelivery
		}
		var priority int
		if err := tx.QueryRow(ctx, `SELECT priority FROM mdm_layer_group_priorities WHERE group_id=$1 FOR KEY SHARE`, groupID).Scan(&priority); errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		} else if err != nil {
			return err
		}
	}
	return nil
}

// Each immutable layer revision stores the full intent fingerprint and an
// operation-specific digest identifying the group written by this save.
type formGroupReceipt struct {
	digest, fingerprint [32]byte
}

func (receipt formGroupReceipt) groupDigest(groupID uuid.UUID) [32]byte {
	return profileDeliveryDigest("brewmdm.mdm-library-profile-form-revision-group/v1", append(receipt.digest[:], groupID[:]...))
}

func upsertFormRevisionGroupAssignmentsTx(ctx context.Context, tx pgx.Tx, session auth.Session, actorID, sessionID, profileID uuid.UUID, identifier, displayName string, groupIDs []uuid.UUID, now time.Time, receipt formGroupReceipt) ([]string, error) {
	assignmentIDs := make([]string, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		var existingID uuid.UUID
		var existingRev int64
		err := tx.QueryRow(ctx, `SELECT a.id, a.current_revision
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE a.selector_kind='group' AND a.group_id=$1 AND a.authoring_kind='profile'
  AND r.state='claim' AND p.profile_identifier=$2
ORDER BY a.id LIMIT 1 FOR UPDATE OF a`, groupID, identifier).Scan(&existingID, &existingRev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			if err := RequireMutableGroupPinTx(ctx, tx, existingID); err != nil {
				return nil, err
			}
		}
		if err := GuardGroupProfileIdentityTx(ctx, tx, groupID, identifier, existingID); err != nil {
			return nil, err
		}
		revDigest := receipt.groupDigest(groupID)
		if err == nil {
			nextRev := existingRev + 1
			if err := insertLayerRevisionRowTx(ctx, tx, session, existingID, nextRev, profileID, actorID, sessionID, revDigest, receipt.fingerprint, now); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, existingID, nextRev); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,group_id,assignment_id) VALUES('assignment',$1,$2)`, groupID, existingID); err != nil {
				return nil, err
			}
			assignmentIDs = append(assignmentIDs, existingID.String())
			continue
		}
		assignmentID := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','group',$2,$3,1,$4,$5)`, assignmentID, groupID, displayName, actorID, now); err != nil {
			return nil, err
		}
		if err := insertLayerRevisionRowTx(ctx, tx, session, assignmentID, 1, profileID, actorID, sessionID, revDigest, receipt.fingerprint, now); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,group_id,assignment_id) VALUES('assignment',$1,$2)`, groupID, assignmentID); err != nil {
			return nil, err
		}
		assignmentIDs = append(assignmentIDs, assignmentID.String())
	}
	return assignmentIDs, nil
}

func insertLayerRevisionRowTx(ctx context.Context, tx pgx.Tx, session auth.Session, assignmentID uuid.UUID, revision int64, profileID, actorID, sessionID uuid.UUID, digest, fingerprint [32]byte, now time.Time) error {
	if session.AgentGrant != nil {
		_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,absent_keys,actor_user_id,agent_use_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,$2,'claim',$3,'{}',$4,$5,$6,$7,$8)`, assignmentID, revision, profileID, actorID, session.AgentGrant.UseID, digest[:], fingerprint[:], now)
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,$2,'claim',$3,'{}',$4,$5,$6,$7,$8)`, assignmentID, revision, profileID, actorID, sessionID, digest[:], fingerprint[:], now)
	return err
}

func (receipt formGroupReceipt) readAssignmentsTx(ctx context.Context, tx pgx.Tx, profileID uuid.UUID, groups []uuid.UUID) ([]string, error) {
	// A later edit can advance these assignments, and unrelated pins can
	// reference the same profile. Match the original operation, not the heads.
	rows, err := tx.Query(ctx, `SELECT a.id, a.group_id, r.idempotency_digest, r.request_fingerprint
FROM mdm_layer_assignment_revisions r JOIN mdm_layer_assignments a ON a.id=r.assignment_id
WHERE a.authoring_kind='profile' AND a.selector_kind='group' AND r.state='claim' AND r.profile_id=$1
ORDER BY a.group_id, a.id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pins := make([]uuid.UUID, 0, len(groups))
	ids := make([]string, 0, len(groups))
	for rows.Next() {
		var id, group uuid.UUID
		var digest, fingerprint []byte
		if err := rows.Scan(&id, &group, &digest, &fingerprint); err != nil {
			return nil, err
		}
		want := receipt.groupDigest(group)
		if !bytes.Equal(digest, want[:]) {
			continue
		}
		if len(ids) >= len(groups) || group != groups[len(ids)] || !bytes.Equal(fingerprint, receipt.fingerprint[:]) {
			return nil, ErrConflict
		}
		pins = append(pins, id)
		ids = append(ids, id.String())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) != len(groups) {
		return nil, ErrConflict
	}
	if len(pins) > 0 {
		if err := codeownership.RequireAllBrowserMutableTx(ctx, tx, "profile_assignment", pins); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

func validateFormRevisionSettings(settings FormRevisionSettings) error {
	if settings.DisplayName == "" || utf8.RuneCountInString(settings.DisplayName) > maxRawProfileDisplayNameRunes || !utf8.ValidString(settings.DisplayName) || strings.ContainsRune(settings.DisplayName, 0) {
		return ErrInvalidProfile
	}
	if settings.PayloadScope != "" && settings.PayloadScope != "System" && settings.PayloadScope != "User" {
		return ErrInvalidProfile
	}
	if settings.PayloadType == "" || settings.PayloadType == managedPreferencesType || settings.PayloadType == loginScriptsType || !custompref.IsGeneratedProfileType(settings.PayloadType) {
		return ErrInvalidProfile
	}
	switch settings.PayloadType {
	case "com.apple.mdm", "com.apple.security.scep", "com.apple.MCX.FileVault2", "com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect":
		return ErrInvalidProfile
	}
	if len(bytes.TrimSpace(settings.Payload)) == 0 {
		return ErrInvalidProfile
	}
	return nil
}

func lookupProfileBuilderFields(payloadType string) ([]schema.BuilderField, error) {
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		return nil, err
	}
	for _, summary := range catalogue.Types {
		if summary.Family != schema.BuilderFamilyProfile || summary.PayloadType != payloadType {
			continue
		}
		descriptor, found, err := schema.LookupBuilderDescriptor(schema.BuilderFamilyProfile, summary.Schema)
		if err != nil {
			return nil, err
		}
		if found {
			return descriptor.Type.Fields, nil
		}
	}
	return nil, nil
}

func renderSettingsFormProfile(validator *Validator, identifier string, settings FormRevisionSettings, profileUUID, payloadUUID uuid.UUID) (Profile, error) {
	if !validPayloadIdentifier(identifier) || strings.HasPrefix(identifier, "com.brewmdm.layer.") || strings.HasPrefix(identifier, "app.brewmdm.") || strings.HasPrefix(identifier, "com.brewmdm.profile.") {
		return Profile{}, ErrInvalidProfile
	}
	fields, err := lookupProfileBuilderFields(settings.PayloadType)
	if err != nil {
		return Profile{}, ErrInvalidProfile
	}
	rawObject, err := decodeStrictJSONMap(settings.Payload)
	if err != nil {
		return Profile{}, ErrInvalidProfile
	}
	payloadDict := make(map[string]any, len(rawObject)+4)
	for key, rawVal := range rawObject {
		switch key {
		case "PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID", "PayloadDisplayName", "PayloadEnabled", "PayloadDescription", "PayloadOrganization":
			return Profile{}, ErrInvalidProfile
		}
		field := findBuilderField(fields, "", key)
		if field == nil {
			return Profile{}, ErrInvalidProfile
		}
		converted, err := convertFormJSONValue(rawVal, field, fields, 0)
		if err != nil {
			return Profile{}, ErrInvalidProfile
		}
		payloadDict[key] = converted
	}
	payloadDict["PayloadType"] = settings.PayloadType
	payloadDict["PayloadVersion"] = 1
	payloadDict["PayloadIdentifier"] = identifier + ".payload"
	payloadDict["PayloadUUID"] = payloadUUID.String()

	scope := settings.PayloadScope
	if scope == "" {
		scope = "System"
	}
	envelope := map[string]any{
		"PayloadType":        "Configuration",
		"PayloadVersion":     1,
		"PayloadScope":       scope,
		"PayloadIdentifier":  identifier,
		"PayloadUUID":        profileUUID.String(),
		"PayloadDisplayName": settings.DisplayName,
		"PayloadContent":     []any{payloadDict},
	}
	raw, err := plist.Marshal(envelope)
	if err != nil {
		return Profile{}, ErrInvalidProfile
	}
	if !FromSettingsForm(raw) {
		return Profile{}, ErrInvalidProfile
	}
	if err := validateRawUpload(validator, raw); err != nil {
		return Profile{}, err
	}
	profile, err := validator.ValidateForLayer(raw)
	if err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func decodeStrictJSONMap(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInvalidProfile
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, ErrInvalidProfile
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalidProfile
		}
		key, ok := keyTok.(string)
		if !ok || strings.ContainsRune(key, 0) {
			return nil, ErrInvalidProfile
		}
		if _, dup := out[key]; dup {
			return nil, ErrInvalidProfile
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, ErrInvalidProfile
		}
		out[key] = val
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return nil, ErrInvalidProfile
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrInvalidProfile
	}
	return out, nil
}

func findBuilderField(fields []schema.BuilderField, parent, key string) *schema.BuilderField {
	from := parent
	if parent != "" {
		for i := range fields {
			if fields[i].Path == parent && fields[i].RecursesTo != "" {
				from = fields[i].RecursesTo
				break
			}
		}
	}
	var fallback *schema.BuilderField
	for i := range fields {
		f := &fields[i]
		expected := f.WireKey
		if from != "" {
			expected = from + "." + f.WireKey
		}
		if f.Path != expected {
			continue
		}
		if key == "" {
			if f.ArrayItem {
				return f
			}
			continue
		}
		if f.WireKey == key && !f.ArrayItem {
			return f
		}
		if f.WireKey == "ANY" && fallback == nil {
			fallback = f
		}
	}
	return fallback
}

func convertFormJSONValue(raw json.RawMessage, field *schema.BuilderField, fields []schema.BuilderField, depth int) (any, error) {
	if depth > 32 {
		return nil, ErrInvalidProfile
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, ErrInvalidProfile
	}
	switch trimmed[0] {
	case '{':
		m, err := decodeStrictJSONMap(trimmed)
		if err != nil {
			return nil, err
		}
		out := make(map[string]any, len(m))
		parentPath := ""
		if field != nil {
			parentPath = field.Path
		}
		for k, v := range m {
			child := findBuilderField(fields, parentPath, k)
			converted, err := convertFormJSONValue(v, child, fields, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = converted
		}
		return out, nil
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, ErrInvalidProfile
		}
		out := make([]any, len(items))
		var itemField *schema.BuilderField
		if field != nil {
			itemField = findBuilderField(fields, field.Path, "")
		}
		for i, item := range items {
			converted, err := convertFormJSONValue(item, itemField, fields, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = converted
		}
		return out, nil
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil || strings.ContainsRune(s, 0) {
			return nil, ErrInvalidProfile
		}
		if field != nil {
			switch field.ValueType {
			case "date":
				parsed, err := time.Parse(time.RFC3339, s)
				if err != nil {
					return nil, ErrInvalidProfile
				}
				return parsed.UTC(), nil
			case "data":
				decoded, err := base64.StdEncoding.DecodeString(s)
				if err != nil {
					return nil, ErrInvalidProfile
				}
				return decoded, nil
			}
		}
		return s, nil
	case 't', 'f':
		var b bool
		if err := json.Unmarshal(trimmed, &b); err != nil {
			return nil, ErrInvalidProfile
		}
		return b, nil
	case 'n':
		return nil, ErrInvalidProfile
	default:
		text := string(trimmed)
		if field != nil && field.ValueType == "real" {
			f, err := strconv.ParseFloat(text, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, ErrInvalidProfile
			}
			return f, nil
		}
		if !strings.ContainsAny(text, ".eE") {
			if n, err := strconv.ParseInt(text, 10, 64); err == nil {
				return n, nil
			}
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, ErrInvalidProfile
		}
		return f, nil
	}
}
