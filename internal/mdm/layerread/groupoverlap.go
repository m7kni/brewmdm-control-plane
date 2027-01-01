package layerread

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// GroupOverlapQuery names the payload being assigned to a group and the
// groups it reaches. Either LayerAssignmentID (the standing group assignment
// a group import or a group layer assignment created, or an all-devices
// profile or declaration assignment) or Kind and SourceID with Include (a cohort publish's source and
// included groups) names the payload. Exclude lists groups whose members the
// assignment leaves out.
type GroupOverlapQuery struct {
	LayerAssignmentID string
	Kind              string
	// SourceID is the cohort workload's source: a declaration id, or the id of
	// one stored profile.
	SourceID string
	Include  []string
	Exclude  []string
}

// MemberOverlap is one member device whose assigned payloads set a setting the
// payload being assigned also sets.
type MemberOverlap struct {
	EnrolmentID string                   `json:"enrolmentId"`
	Overlaps    []settingoverlap.Overlap `json:"overlaps"`
	// SingleCopyClashes are the single-copy payload types the payload being
	// assigned shares with a profile the member already has.
	SingleCopyClashes []settingoverlap.Clash `json:"singleCopyClashes"`
}

// OverlapPayload names the payload being assigned.
type OverlapPayload struct {
	Kind       string  `json:"kind"`
	ID         string  `json:"id"`
	Identifier string  `json:"identifier"`
	Name       *string `json:"name"`
}

// Comparison says how much of the payload being assigned can be compared with
// other payloads.
const (
	// ComparisonFull: every setting the payload sets was compared.
	ComparisonFull = "full"
	// ComparisonPartial: it also sets something that is not compared, such as a
	// custom preference domain.
	ComparisonPartial = "partial"
	// ComparisonNone: it sets nothing that can be compared, so no member was.
	ComparisonNone = "none"
)

// GroupOverlaps is the warning for one group assignment, computed from what
// each member already has assigned. It is value-free (payload names and Apple
// keys only) and never refuses anything.
//
// Members counts the enabled MDM device enrolments the assignment reaches
// through its groups: those matched to a group endpoint and agentless members,
// which a cohort publish reaches in a dynamic group only. Checked is how many
// of them were compared; Truncated says that the read's bounds left some out.
// Unmatched and Agentless count group devices that cannot be compared:
// Unmatched has no enabled device enrolment this assignment can reach, and
// Agentless is an agentless member the assignment does not reach (a cohort
// holds one a static group lists as unknown).
//
// A standing group profile assignment is not composed onto a device that still
// has a direct profile assignment (the layer evaluation leaves such a device on
// its direct profiles), so for that payload those devices are Held: counted,
// not compared, because the group profile would not land on them.
//
// Uncomparable counts the checked members that also have an assigned payload
// whose settings cannot be read, or that holds managed preference domains
// (which can set what the payload sets and are not compared). Pending is true while work that can change
// what a checked member has assigned is queued, withheld, refused or blocked
// (memberWorkQueued): an empty Affected list is then not "no overlaps".
type GroupOverlaps struct {
	Payload               OverlapPayload         `json:"payload"`
	Comparison            string                 `json:"comparison"`
	Members               int                    `json:"members"`
	Checked               int                    `json:"checked"`
	Unmatched             int                    `json:"unmatched"`
	Agentless             int                    `json:"agentless"`
	Held                  int                    `json:"held"`
	Uncomparable          int                    `json:"uncomparable"`
	Truncated             bool                   `json:"truncated"`
	Pending               bool                   `json:"pending"`
	Affected              []MemberOverlap        `json:"affected"`
	LayerIdentityOverlaps []LayerIdentityOverlap `json:"layerIdentityOverlaps,omitempty"`
	FleetClaims           []FleetClaim           `json:"fleetClaims,omitempty"`
}

// WithGroupOverlapLimits lowers the bounds of the group overlap read, never
// above the limits file; a zero keeps that bound.
func (s *Service) WithGroupOverlapLimits(limits GroupOverlapLimits) *Service {
	if s == nil {
		return s
	}
	if limits.Groups > 0 {
		s.overlap.Groups = min(s.overlap.Groups, limits.Groups)
	}
	if limits.Members > 0 {
		s.overlap.Members = min(s.overlap.Members, limits.Members)
	}
	if limits.Bodies > 0 {
		s.overlap.Bodies = min(s.overlap.Bodies, limits.Bodies)
	}
	if limits.BodyBytes > 0 {
		s.overlap.BodyBytes = min(s.overlap.BodyBytes, limits.BodyBytes)
	}
	return s
}

func (s *Service) overlapGroups(values []string) ([]uuid.UUID, error) {
	if len(values) > s.overlap.Groups {
		return nil, ErrInvalidInput
	}
	out := make([]uuid.UUID, 0, len(values))
	seen := map[uuid.UUID]bool{}
	for _, value := range values {
		id, err := canonicalID(value)
		if err != nil {
			return nil, err
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// requireGroupOverlapRead checks every authority the read needs before anything
// is resolved, so a refused caller learns nothing about which payloads, groups
// or assignments exist. fleet.read covers what each device has assigned and
// device-groups.read the groups' membership; a standing group assignment is an
// operations.read object. An agent credential's admitted use carries
// fleet.read, with the issuer's own authority rechecked for the rest; a
// read-scoped token maps to one capability and is never enough.
func requireGroupOverlapRead(ctx context.Context, tx pgx.Tx, session auth.Session, assignment bool) error {
	needed := []authz.Capability{authz.DeviceGroupsRead}
	if assignment {
		needed = append(needed, authz.OperationsRead)
	}
	if session.AgentGrant != nil && session.ReadGrant == nil {
		if auth.RequireAgentGrant(ctx, tx, session, authz.FleetRead, false, needed...) != nil {
			return ErrForbidden
		}
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	for _, capability := range append(needed, authz.FleetRead) {
		if auth.RequireActorCapabilityRead(ctx, tx, session, now, capability) != nil {
			return ErrForbidden
		}
	}
	return nil
}

// overlapCandidate is the payload being assigned and how much of it compares.
type overlapCandidate struct {
	payload    settingoverlap.Payload
	comparison string
	assignment uuid.UUID
	revision   int64
	fleet      bool
}

func newOverlapCandidate(payload settingoverlap.Payload, read settingoverlap.Read) overlapCandidate {
	payload.Settings = read.Settings
	payload.PayloadTypes = read.PayloadTypes
	candidate := overlapCandidate{payload: payload, comparison: ComparisonFull}
	switch {
	case len(read.Settings) == 0:
		candidate.comparison = ComparisonNone
	case read.Skipped || read.Opaque:
		candidate.comparison = ComparisonPartial
	}
	return candidate
}

// GroupOverlaps reads the settings the payload being assigned to the groups
// shares with what the groups' members already have assigned. It needs
// fleet.read and device-groups.read (and operations.read for a standing group
// assignment), and discloses which enrolments the groups hold and how many, as
// the group directory does to a device-groups.read caller, with the payload and
// key names the per-device configuration read shows a fleet.read caller.
func (s *Service) GroupOverlaps(ctx context.Context, session auth.Session, query GroupOverlapQuery) (GroupOverlaps, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return GroupOverlaps{}, ErrForbidden
	}
	include, err := s.overlapGroups(query.Include)
	if err != nil {
		return GroupOverlaps{}, err
	}
	exclude, err := s.overlapGroups(query.Exclude)
	if err != nil {
		return GroupOverlaps{}, err
	}
	var assignment, source uuid.UUID
	if query.LayerAssignmentID != "" {
		if query.Kind != "" || query.SourceID != "" || len(include) != 0 || len(exclude) != 0 {
			return GroupOverlaps{}, ErrInvalidInput
		}
		if assignment, err = canonicalID(query.LayerAssignmentID); err != nil {
			return GroupOverlaps{}, err
		}
	} else {
		if (query.Kind != settingoverlap.KindDeclaration && query.Kind != settingoverlap.KindProfile) || len(include) == 0 {
			return GroupOverlaps{}, ErrInvalidInput
		}
		if source, err = canonicalID(query.SourceID); err != nil {
			return GroupOverlaps{}, err
		}
	}
	var result GroupOverlaps
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireGroupOverlapRead(ctx, tx, session, assignment != uuid.Nil); err != nil {
			return err
		}
		var candidate overlapCandidate
		var err error
		standing := assignment != uuid.Nil
		if standing {
			var group uuid.UUID
			if candidate, group, err = s.layerCandidate(ctx, tx, assignment); err != nil {
				return err
			}
			if group != uuid.Nil {
				include = []uuid.UUID{group}
			}
		} else if candidate, err = s.sourceCandidate(ctx, tx, query.Kind, source); err != nil {
			return err
		}
		named := append(append([]uuid.UUID{}, include...), exclude...)
		var missing bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM unnest($1::uuid[]) AS named(id) WHERE NOT EXISTS(SELECT 1 FROM device_groups g WHERE g.id=named.id))`, named).Scan(&missing); err != nil {
			return ErrUnavailable
		}
		if missing {
			return ErrNotFound
		}
		p := candidate.payload
		result = GroupOverlaps{Payload: OverlapPayload{Kind: p.Kind, ID: p.ID, Identifier: p.Identifier, Name: p.Name}, Comparison: candidate.comparison, Affected: []MemberOverlap{}}
		return s.compareMembers(ctx, tx, candidate, standing, include, exclude, &result)
	})
	if err != nil {
		return GroupOverlaps{}, err
	}
	return result, nil
}

// groupMembersSQL resolves the groups' current members. $1 and $2 are the
// included and excluded groups and $3 is true for a standing group assignment.
// An endpoint member is its agent-matched enrolment, the walk the layer
// composer and the cohort evaluation make. An agentless member is an enrolment
// itself: the layer composer reaches it in any group, and the cohort evaluation
// judges it for a dynamic group only. Only an enabled enrolment of a channel the
// assignment targets counts as a device: the composer's device channel, or a
// cohort's macOS device channels. $4 bounds the ids returned.
const groupMembersSQL = `WITH included_endpoint AS (
  SELECT DISTINCT membership.endpoint_id FROM device_groups g
   JOIN device_group_memberships membership ON membership.group_id=g.id AND membership.revision=g.current_revision
   WHERE g.id=ANY($1::uuid[])
   AND NOT EXISTS(SELECT 1 FROM device_groups other JOIN device_group_memberships out ON out.group_id=other.id AND out.revision=other.current_revision
    WHERE other.id=ANY($2::uuid[]) AND out.endpoint_id=membership.endpoint_id)
 ), excluded_enrolment AS (
  SELECT enrolment.id FROM device_groups g
   JOIN device_group_memberships membership ON membership.group_id=g.id AND membership.revision=g.current_revision
   JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=membership.endpoint_id AND corr.status='verified'
   JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=corr.device_channel_id
   WHERE g.id=ANY($2::uuid[])
  UNION
  SELECT membership.enrolment_id FROM device_groups g
   JOIN device_group_enrolment_memberships membership ON membership.group_id=g.id AND membership.revision=g.current_revision
   WHERE g.id=ANY($2::uuid[])
 ), agentless AS (
  SELECT membership.enrolment_id AS id, $3 OR bool_or(EXISTS(SELECT 1 FROM device_group_rules rule WHERE rule.group_id=g.id)) AS reached
   FROM device_groups g
   JOIN device_group_enrolment_memberships membership ON membership.group_id=g.id AND membership.revision=g.current_revision
   WHERE g.id=ANY($1::uuid[]) AND membership.enrolment_id NOT IN (SELECT id FROM excluded_enrolment)
   GROUP BY membership.enrolment_id
 ), eligible AS (
  SELECT enrolment.id, enrolment.device_channel_id FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
   WHERE enrolment.enabled AND NOT enrolment.checked_out
   AND CASE WHEN $3 THEN enrolment.enrolment_type='device' ELSE enrolment.enrolment_type IN ('device','user-enrollment-device') AND device.platform='macos' END
 ), matched AS (
  SELECT included_endpoint.endpoint_id, eligible.id FROM included_endpoint
   JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=included_endpoint.endpoint_id AND corr.status='verified'
   JOIN eligible ON eligible.device_channel_id=corr.device_channel_id
 ), reached AS (
  SELECT id FROM matched WHERE id NOT IN (SELECT id FROM excluded_enrolment)
  UNION
  SELECT agentless.id FROM agentless JOIN eligible ON eligible.id=agentless.id WHERE agentless.reached
 )
 SELECT (SELECT count(*) FROM reached),
  (SELECT count(*) FROM included_endpoint WHERE endpoint_id NOT IN (SELECT endpoint_id FROM matched))
   + (SELECT count(*) FROM agentless WHERE id NOT IN (SELECT id FROM eligible)),
  (SELECT count(*) FROM agentless JOIN eligible ON eligible.id=agentless.id WHERE agentless.id NOT IN (SELECT id FROM reached)),
  ARRAY(SELECT id FROM reached ORDER BY id LIMIT $4)`

func (s *Service) compareMembers(ctx context.Context, tx pgx.Tx, candidate overlapCandidate, standing bool, include, exclude []uuid.UUID, result *GroupOverlaps) error {
	var members []uuid.UUID
	nativeFleet := candidate.fleet && candidate.payload.Kind == settingoverlap.KindDeclaration
	if candidate.fleet {
		// This is evaluated coverage, not a prediction of future eligibility.
		// The manifest evaluator materialises native claims; it does not write
		// the profile layer composer's citations.
		var row pgx.Row
		if nativeFleet {
			row = tx.QueryRow(ctx, standingDeclarationMembersSQL, candidate.assignment, s.overlap.Members+1)
		} else {
			row = tx.QueryRow(ctx, standingEvaluatedMembersSQL, candidate.assignment, candidate.revision, s.overlap.Members+1)
		}
		if err := row.Scan(&members); err != nil {
			return ErrUnavailable
		}
		result.Members = len(members)
		if len(members) > s.overlap.Members {
			members = members[:s.overlap.Members]
			result.Truncated = true
		}
		if result.Comparison == ComparisonFull {
			result.Comparison = ComparisonPartial
		}
	} else if err := tx.QueryRow(ctx, groupMembersSQL, include, exclude, standing, s.overlap.Members).Scan(&result.Members, &result.Unmatched, &result.Agentless, &members); err != nil {
		return ErrUnavailable
	}
	if standing && !nativeFleet {
		identityMembers := members
		if !candidate.fleet {
			// Use the actual group layer snapshot for identity matches, including
			// agentless matches independently of the legacy Apple-key read.
			if err := tx.QueryRow(ctx, standingEvaluatedMembersSQL, candidate.assignment, candidate.revision, s.overlap.Members+1).Scan(&identityMembers); err != nil {
				return ErrUnavailable
			}
			if len(identityMembers) > s.overlap.Members {
				identityMembers = identityMembers[:s.overlap.Members]
				result.Truncated = true
			}
		}
		if err := s.layerIdentityOverlaps(ctx, tx, candidate, identityMembers, result); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_triggers WHERE kind='standing_profile' AND (NOT $1 OR assignment_id=$2))
OR ($1 AND EXISTS(SELECT 1 FROM mdm_layer_assignments a
 JOIN mdm_enrolments e ON e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 JOIN mdm_devices d USING(device_channel_id)
 LEFT JOIN mdm_layer_device_state h ON h.enrolment_id=e.id
 WHERE a.id=$2 AND d.platform IN ('macos','ios') AND (a.selector_platform IS NULL OR a.selector_platform=d.platform)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
 AND (h.enrolment_id IS NULL OR h.dirty_seq>h.evaluated_seq)))`, candidate.fleet, candidate.assignment).Scan(&result.Pending); err != nil {
			return ErrUnavailable
		}
	}
	if !standing && candidate.payload.Kind == settingoverlap.KindDeclaration {
		declaration, err := canonicalid.Read(candidate.payload.ID)
		if err != nil {
			return ErrUnavailable
		}
		if err := s.fleetClaims(ctx, tx, declaration, members, result); err != nil {
			return err
		}
	}
	// A payload with nothing comparable can still take a member's one copy of
	// a payload type.
	singleCopy := slices.ContainsFunc(candidate.payload.PayloadTypes, func(payloadType string) bool {
		return schema.SingleCopyProfilePayload(payloadType, "iOS")
	})
	if candidate.comparison == ComparisonNone && !singleCopy {
		// Nothing the payload sets can be compared, so no member is: the counts
		// say who is in the groups and Checked stays zero.
		return nil
	}
	result.Truncated = result.Truncated || result.Members > len(members)
	if standing && candidate.payload.Kind == settingoverlap.KindProfile {
		kept, err := withoutDirectProfiles(ctx, tx, members)
		if err != nil {
			return err
		}
		result.Held = len(members) - len(kept)
		members = kept
	}
	if err := s.comparePayloads(ctx, tx, candidate, members, singleCopy, result); err != nil {
		return err
	}
	pending, err := memberWorkQueued(ctx, tx, members[:result.Checked], include)
	result.Pending = result.Pending || pending
	return err
}

// DraftOverlaps compares the editor's schema keys with assigned bodies in
// the caller's authorised snapshot. No draft body is required or retained.
func (s *Service) DraftOverlaps(ctx context.Context, tx pgx.Tx, payload settingoverlap.Payload, members []uuid.UUID) (GroupOverlaps, error) {
	result := GroupOverlaps{}
	if len(members) > s.overlap.Members {
		members = members[:s.overlap.Members]
		result.Truncated = true
	}
	err := s.comparePayloads(ctx, tx, overlapCandidate{payload: payload}, members, false, &result)
	return result, err
}

func (s *Service) comparePayloads(ctx context.Context, tx pgx.Tx, candidate overlapCandidate, members []uuid.UUID, singleCopy bool, result *GroupOverlaps) error {
	assigned, err := s.assignedPayloadRows(ctx, tx, members)
	if err != nil {
		return err
	}
	within := members
	bodies := newPayloadBodies()
	for i, member := range members {
		if !bodies.add(assigned[member], s.overlap.Bodies, s.overlap.BodyBytes) {
			// The rest would parse more than one read may: they stay unchecked.
			within = members[:i]
			result.Truncated = true
			break
		}
	}
	if err := bodies.load(ctx, tx); err != nil {
		return err
	}
	platforms := map[uuid.UUID]string{}
	if singleCopy {
		if platforms, err = devicePlatforms(ctx, tx, within); err != nil {
			return err
		}
	}
	compared := map[string]bool{}
	for _, setting := range candidate.payload.Settings {
		compared[setting.Canonical] = true
	}
	for _, member := range within {
		payloads, opaque := []settingoverlap.Payload{candidate.payload}, false
		for _, row := range assigned[member] {
			// What the member already has, without the payload being assigned (it
			// may already be on the member, and replaces one of its identifier).
			if row.payload.Kind == candidate.payload.Kind && row.payload.Identifier == candidate.payload.Identifier {
				continue
			}
			read := bodies.read[row.body]
			// A payload that cannot be read, or that holds whole preference
			// domains, may set what the candidate sets without saying so.
			opaque = opaque || read.Opaque || read.Domains
			payload := row.payload
			payload.PayloadTypes = read.PayloadTypes
			for _, setting := range read.Settings {
				if compared[setting.Canonical] {
					payload.Settings = append(payload.Settings, setting)
				}
			}
			payloads = append(payloads, payload)
		}
		if opaque {
			result.Uncomparable++
		}
		// Only the clashes the payload being assigned takes part in.
		clashes := slices.DeleteFunc(settingoverlap.SingleCopyClashes(platforms[member], payloads), func(clash settingoverlap.Clash) bool {
			return !slices.ContainsFunc(clash.Sources, func(source settingoverlap.ClashSource) bool {
				return source.Kind == candidate.payload.Kind && source.ID == candidate.payload.ID
			})
		})
		if overlaps := settingoverlap.WithoutClashes(settingoverlap.Overlaps(payloads), clashes); len(overlaps) > 0 || len(clashes) > 0 {
			result.Affected = append(result.Affected, MemberOverlap{EnrolmentID: member.String(), Overlaps: overlaps, SingleCopyClashes: clashes})
		}
	}
	result.Checked = len(within)
	return nil
}

// withoutDirectProfiles drops the members whose direct profiles keep the layer
// evaluation from composing a group profile onto them (its own predicate).
func withoutDirectProfiles(ctx context.Context, tx pgx.Tx, members []uuid.UUID) ([]uuid.UUID, error) {
	kept := []uuid.UUID{}
	rows, err := tx.Query(ctx, `SELECT member.id FROM unnest($1::uuid[]) AS member(id)
 WHERE NOT EXISTS(SELECT 1 FROM mdm_profile_assignments a WHERE a.enrolment_id=member.id AND a.owner='direct'
  AND (a.desired_present OR a.transition_state<>'absent' OR a.blocking_predecessor_queue_id IS NOT NULL
   OR EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue q ON q.id=ownership.queue_id WHERE ownership.assignment_id=a.id AND q.state IN ('queued','in_flight'))))
 ORDER BY member.id`, members)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, ErrUnavailable
		}
		kept = append(kept, id)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return kept, nil
}

// memberWorkQueued reports whether work that can change what any member has
// assigned is not settled, and errs towards saying so. It is the per-device
// read's own predicate for queued and withheld evaluation work, over several
// members:
//
//   - a layer trigger for the member, for a group it is in or is composed from,
//     or for an assignment that cites it or selects it or one of those groups;
//   - a membership revision of one of those groups the composer has not expanded;
//   - an evaluation that is due, or whose binding to an agent has changed since;
//   - a latest evaluation that withholds a change or rejected a unit;
//   - a device no evaluation has started for, when a standing claim reaches it;
//   - cohort work for the member that is pending, or blocked while it is still
//     the member's accepted authority (an app workload does not change a
//     profile or declaration, so it is not counted).
//
// groups are further groups whose queued work counts. Delivery of what is
// already assigned is not counted: the comparison reads desired payloads, which
// delivery does not change.
func memberWorkQueued(ctx context.Context, tx pgx.Tx, members, groups []uuid.UUID) (bool, error) {
	var queued bool
	err := tx.QueryRow(ctx, `WITH member AS (
  SELECT enrolment.id, enrolment.device_channel_id, enrolment.enabled AND enrolment.enrolment_type='device' AS composed
  FROM mdm_enrolments enrolment WHERE enrolment.id=ANY($1::uuid[])
 ), member_group AS (
  SELECT member.id AS enrolment_id, g.id AS group_id FROM member
   JOIN mdm_agent_device_correlations corr ON corr.device_channel_id=member.device_channel_id AND corr.status='verified'
   JOIN device_group_memberships membership ON membership.endpoint_id=corr.agent_device_id
   JOIN device_groups g ON g.id=membership.group_id AND g.current_revision=membership.revision
   WHERE member.composed
  UNION SELECT member.id, g.id FROM member
   JOIN device_group_enrolment_memberships membership ON membership.enrolment_id=member.id
   JOIN device_groups g ON g.id=membership.group_id AND g.current_revision=membership.revision
   WHERE member.composed
 ), cited AS (
  SELECT c.cited_kind, c.cited_id FROM mdm_layer_enrolment_citations c JOIN member ON member.id=c.enrolment_id
 ), related_group AS (
  SELECT group_id AS id FROM member_group
  UNION SELECT cited_id FROM cited WHERE cited_kind='group'
  UNION SELECT unnest($2::uuid[])
 ), related_assignment AS (
  SELECT cited_id AS id FROM cited WHERE cited_kind='assignment'
  UNION SELECT a.id FROM mdm_layer_assignments a WHERE a.enrolment_id IN (SELECT id FROM member) OR a.group_id IN (SELECT id FROM related_group)
 )
 SELECT EXISTS(SELECT 1 FROM mdm_layer_triggers t WHERE t.enrolment_id IN (SELECT id FROM member)
   OR t.group_id IN (SELECT id FROM related_group) OR t.assignment_id IN (SELECT id FROM related_assignment))
  OR EXISTS(SELECT 1 FROM mdm_layer_group_priorities priority JOIN device_groups g ON g.id=priority.group_id
   WHERE priority.group_id IN (SELECT id FROM related_group) AND g.current_revision<>priority.last_expanded_revision)
  OR EXISTS(SELECT 1 FROM mdm_layer_device_state head JOIN member ON member.id=head.enrolment_id
   LEFT JOIN mdm_agent_device_correlations corr ON corr.device_channel_id=member.device_channel_id
   WHERE head.evaluated_seq<head.dirty_seq
    OR head.latest_evaluation_id IS NOT NULL AND (head.correlation_agent_device_id IS DISTINCT FROM corr.agent_device_id OR head.correlation_status IS DISTINCT FROM corr.status))
  OR EXISTS(SELECT 1 FROM mdm_layer_device_state head JOIN mdm_layer_evaluations latest ON latest.id=head.latest_evaluation_id
   WHERE head.enrolment_id IN (SELECT id FROM member) AND (jsonb_array_length(latest.withheld_changes)>0 OR jsonb_array_length(latest.unit_rejections)>0))
  OR EXISTS(SELECT 1 FROM member WHERE member.composed
   AND NOT EXISTS(SELECT 1 FROM mdm_layer_device_state head WHERE head.enrolment_id=member.id)
   AND EXISTS(SELECT 1 FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
    WHERE a.enrolment_id=member.id OR a.group_id IN (SELECT mine.group_id FROM member_group mine WHERE mine.enrolment_id=member.id)))
  OR EXISTS(SELECT 1 FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions revision ON revision.id=o.revision_id
   WHERE o.enrolment_id IN (SELECT id FROM member) AND revision.kind<>'app'
   AND (o.state='pending' OR o.state='blocked' AND EXISTS(SELECT 1 FROM mdm_cohort_target_heads head WHERE head.authority_outbox_id=o.id)))`, members, groups).Scan(&queued)
	if err != nil {
		return false, ErrUnavailable
	}
	return queued, nil
}

// layerCandidate reads a standing assignment's current claim and, for a
// group selector, its target group.
func (s *Service) layerCandidate(ctx context.Context, tx pgx.Tx, assignment uuid.UUID) (overlapCandidate, uuid.UUID, error) {
	var group *uuid.UUID
	var kind, name, selector string
	var revision int64
	var profileID, revisionID *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT a.group_id,a.authoring_kind,a.display_name,r.profile_id,r.declaration_revision_id,a.selector_kind,r.revision FROM mdm_layer_assignments a
 JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
 WHERE a.id=$1 AND a.selector_kind IN ('group','all-devices') AND r.state='claim'`, assignment).Scan(&group, &kind, &name, &profileID, &revisionID, &selector, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return overlapCandidate{}, uuid.Nil, ErrNotFound
	}
	if err != nil || (group == nil && selector != "all-devices") {
		return overlapCandidate{}, uuid.Nil, ErrUnavailable
	}
	var groupID uuid.UUID
	if group != nil {
		groupID = *group
	}
	makeCandidate := func(payload settingoverlap.Payload, read settingoverlap.Read) overlapCandidate {
		c := newOverlapCandidate(payload, read)
		c.assignment, c.revision, c.fleet = assignment, revision, selector == "all-devices"
		return c
	}
	// A claim that only withholds keys, or that names a declaration the builder
	// does not author, sets nothing that can be compared.
	none := settingoverlap.Payload{Kind: settingoverlap.KindProfile, ID: assignment.String(), Identifier: assignment.String(), Name: &name}
	if kind != "profile" {
		none.Kind = settingoverlap.KindDeclaration
	}
	switch {
	case profileID != nil:
		p := settingoverlap.Payload{Kind: settingoverlap.KindProfile, ID: profileID.String()}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT profile_identifier,NULLIF(display_name,''),raw_profile FROM mdm_profiles WHERE id=$1`, *profileID).Scan(&p.Identifier, &p.Name, &raw); err != nil {
			return overlapCandidate{}, uuid.Nil, ErrUnavailable
		}
		return makeCandidate(p, settingoverlap.ReadProfile(raw)), groupID, nil
	case revisionID != nil:
		p := settingoverlap.Payload{Kind: settingoverlap.KindDeclaration}
		var class, declarationType string
		var payload []byte
		// A fleet declaration follows changes to its current revision; the
		// revision the claim names only identifies the declaration.
		err := tx.QueryRow(ctx, `SELECT d.id::text,d.identifier,d.display_name,d.declaration_class,d.declaration_type,body.payload
 FROM mdm_declaration_revisions h JOIN mdm_declarations d ON d.id=h.declaration_id AND `+builderread.OperatorDeclarationSQL()+`
 JOIN mdm_declaration_revisions body ON body.declaration_id=d.id AND body.id=CASE WHEN $2 THEN d.current_revision_id ELSE h.id END
 WHERE h.id=$1`, *revisionID, selector == "all-devices").Scan(&p.ID, &p.Identifier, &p.Name, &class, &declarationType, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return makeCandidate(none, settingoverlap.Read{}), groupID, nil
		}
		if err != nil {
			return overlapCandidate{}, uuid.Nil, ErrUnavailable
		}
		return makeCandidate(p, settingoverlap.ReadDeclaration(class, declarationType, payload)), groupID, nil
	}
	return makeCandidate(none, settingoverlap.Read{}), groupID, nil
}

// sourceCandidate reads the source a cohort workload names: a declaration's
// current revision, or one stored profile that is not a compiled layer unit.
func (s *Service) sourceCandidate(ctx context.Context, tx pgx.Tx, kind string, source uuid.UUID) (overlapCandidate, error) {
	p := settingoverlap.Payload{Kind: kind, ID: source.String()}
	var read settingoverlap.Read
	var err error
	if kind == settingoverlap.KindProfile {
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT profile_identifier,NULLIF(display_name,''),raw_profile FROM mdm_profiles WHERE id=$1 AND source<>'layer_compiled'`, source).Scan(&p.Identifier, &p.Name, &raw)
		if err == nil {
			read = settingoverlap.ReadProfile(raw)
		}
	} else {
		var class, declarationType string
		var payload []byte
		err = tx.QueryRow(ctx, `SELECT d.identifier,d.display_name,d.declaration_class,d.declaration_type,h.payload
 FROM mdm_declarations d JOIN mdm_declaration_revisions h ON h.id=d.current_revision_id AND h.declaration_id=d.id
 WHERE d.id=$1 AND `+builderread.OperatorDeclarationSQL(), source).Scan(&p.Identifier, &p.Name, &class, &declarationType, &payload)
		if err == nil {
			read = settingoverlap.ReadDeclaration(class, declarationType, payload)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return overlapCandidate{}, ErrNotFound
	}
	if err != nil {
		return overlapCandidate{}, ErrUnavailable
	}
	return newOverlapCandidate(p, read), nil
}
