package builderread

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// MaximumLibraryItems bounds each family of the library read. Past it the read
// is "partial" and the console says so; it never pages silently.
const MaximumLibraryItems = 500

// Status words, as the frozen mock uses them and nothing else.
const (
	StatusOK      = "OK"
	StatusWarn    = "WARN"
	StatusFail    = "FAIL"
	StatusInfo    = "INFO"
	StatusRetired = "RETIRED"
)

var ErrUnavailable = errors.New("MDM builder read is unavailable")

// Library is the combined configuration library: operator-authored
// declarations and authored profiles in one list, worst target state first.
type Library struct {
	Status string        `json:"status"`
	ReadAt time.Time     `json:"readAt"`
	Items  []LibraryItem `json:"items"`
}

// LibraryItem is one configuration. Name is the operator-chosen display name
// of a declaration or the display name of the newest authored profile body,
// null when none was set. No payload, profile body, asset content,
// server token or body digest is included: a server token is an unsalted
// digest over the payload text, so it would let a fleet.read caller confirm a
// guessed value. RevisionID is the declaration's current revision id. For a
// library profile it is the current library revision, which a delivery copy
// stored later never displaces; LibraryRevision is that revision's number.
// For a profile with no library revisions (an editor profile) it is the id of
// the newest authored body with this PayloadIdentifier, and LibraryRevision
// is absent.
type LibraryItem struct {
	Kind              string            `json:"kind"`
	ID                string            `json:"id"`
	Identifier        string            `json:"identifier"`
	Name              *string           `json:"name"`
	Class             string            `json:"class"`
	Type              *string           `json:"type"`
	PayloadTypes      []string          `json:"payloadTypes"`
	EditorKind        string            `json:"editorKind,omitempty"`
	RevisionID        string            `json:"revisionId"`
	RevisionCount     int64             `json:"revisionCount"`
	LibraryRevision   *int64            `json:"libraryRevision,omitempty"`
	UpdatedAt         time.Time         `json:"updatedAt"`
	Targets           LibraryTargets    `json:"targets"`
	LayerAssignments  *LayerAssignments `json:"layerAssignments"`
	StandingPlatforms []string          `json:"standingPlatforms,omitempty"`
	Worst             string            `json:"worst"`
}

// LibraryTargets counts per-target states. For a declaration a target is an
// intended enrolment, classified against the current revision's server token exactly
// as the device Declarations tab classifies drift (matched is OK; invalid is
// FAIL; pending, stale-token and inactive are WARN). For a profile a target is
// a distinct intended enrolment across direct, standing and cohort sources.
// Profile delivery is judged against the enrolment's desired body, which can
// be an older or compiled revision. A removal not yet absent is Withdrawing,
// outside Total, so OK+Warn+Fail never exceeds Total.
type LibraryTargets struct {
	Total       int64 `json:"total"`
	OK          int64 `json:"ok"`
	Warn        int64 `json:"warn"`
	Fail        int64 `json:"fail"`
	Withdrawing int64 `json:"withdrawing"`
	// Unactivated counts a configuration's targets whose enrolment has no
	// assigned activation listing it in StandardConfigurations. Such a
	// configuration is delivered but never activated, so it stays pending.
	// Always 0 for any other class and for a profile.
	Unactivated int64 `json:"unactivated"`
}

// LayerAssignments counts the BMC-0181 layer claims that cite an authored
// profile with this PayloadIdentifier. GroupNames lists the current group
// names once each, not the number of claims or current device members. It
// is nil when names are withheld and non-nil when they were read. GroupIDs
// follow the same visibility rule so the console can match live group choices.
type LayerAssignments struct {
	Groups     int64    `json:"groups"`
	Devices    int64    `json:"devices"`
	GroupNames []string `json:"groupNames"`
	GroupIDs   []string `json:"groupIds,omitempty"`
}

func worstRank(status string) int {
	switch status {
	case StatusFail:
		return 0
	case StatusWarn:
		return 1
	case StatusOK:
		return 2
	case StatusInfo:
		return 3
	default:
		return 4
	}
}

// DeclarationWorst and ProfileWorst are the only roll-up rules.
func DeclarationWorst(targets LibraryTargets) string {
	switch {
	case targets.Fail > 0:
		return StatusFail
	case targets.Warn > 0 || targets.Unactivated > 0:
		return StatusWarn
	case targets.Total > 0:
		return StatusOK
	default:
		return StatusInfo
	}
}

// ProfileWorst marks an authored profile RETIRED when it once had intents and
// now has none desired, none in flight and no layer claim.
func ProfileWorst(targets LibraryTargets, everAssigned int64, layer LayerAssignments, standing bool) string {
	switch {
	case targets.Fail > 0:
		return StatusFail
	case targets.Warn > 0 || targets.Withdrawing > 0:
		return StatusWarn
	case targets.Total > 0:
		return StatusOK
	case everAssigned > 0 && layer.Groups == 0 && layer.Devices == 0 && !standing:
		return StatusRetired
	default:
		return StatusInfo
	}
}

// reportedSQL expands each assigned enrolment's latest declarations status
// report ONCE into (enrolment, report key, identifier, item) rows; callers
// join targets to it instead of re-expanding a report per assignment. When a
// report repeats an identifier the LAST entry wins, as on the device
// Declarations tab (deviceread.reportedDeclarations overwrites). Server
// tokens stay inside SQL and Go classification; no response carries one. A
// fact from a report of an earlier authentication generation (before a wipe
// and re-enrolment) is not evidence about the current one, so it is skipped
// and its targets read as pending (BMC-0403).
var reportedSQL = `SELECT DISTINCT ON (f.enrolment_id, k.report_key, e.item->>'identifier')
      f.enrolment_id, k.report_key, e.item->>'identifier' AS identifier, e.item
    FROM mdm_declaration_status_facts f
    CROSS JOIN (VALUES ('activations'), ('configurations'), ('assets'), ('management')) AS k(report_key)
    CROSS JOIN LATERAL jsonb_array_elements(
      CASE WHEN jsonb_typeof(f.value -> k.report_key) = 'array' THEN f.value -> k.report_key ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS e(item, ordinal)
    WHERE f.path = 'management.declarations' AND e.item->>'identifier' IS NOT NULL
      AND EXISTS (SELECT 1 FROM mdm_declaration_assignments x WHERE x.enrolment_id = f.enrolment_id)
      AND ` + statusfacts.UsableStatusFactPredicate("f") + `
    ORDER BY f.enrolment_id, k.report_key, e.item->>'identifier', e.ordinal DESC`

var scopedDeclarationTargetsSQL = `SELECT h.id, ` + DeclarationStateSQL(`h.declaration_class`) + ` AS state,
  (h.declaration_class = 'configuration' AND NOT EXISTS (
    SELECT 1 FROM mdm_declaration_assignments act
    JOIN mdm_declarations activation ON activation.id = act.declaration_id AND activation.declaration_class = 'activation'
    JOIN mdm_declaration_revisions activation_revision ON activation_revision.id = activation.current_revision_id AND activation_revision.declaration_id = activation.id
    WHERE act.enrolment_id = a.enrolment_id
      AND jsonb_typeof(activation_revision.payload -> 'StandardConfigurations') = 'array'
      AND activation_revision.payload -> 'StandardConfigurations' ? h.identifier)) AS unactivated
  FROM heads h
  JOIN scoped_intended a ON a.declaration_id = h.id
  LEFT JOIN mdm_declaration_assignments materialised USING (declaration_id,enrolment_id)
  LEFT JOIN reported rep ON materialised.id IS NOT NULL AND rep.enrolment_id = a.enrolment_id AND rep.report_key = h.report_key AND rep.identifier = h.identifier`

// declarationTargetsSQL classifies each assignment against its enrolment's
// expanded report, exactly as the device Declarations tab classifies drift.
var declarationTargetsSQL = `SELECT h.id, ` + DeclarationStateSQL(`h.declaration_class`) + ` AS state,
  (h.declaration_class = 'configuration' AND NOT EXISTS (
    SELECT 1 FROM mdm_declaration_assignments act
    JOIN mdm_declarations activation ON activation.id = act.declaration_id AND activation.declaration_class = 'activation'
    JOIN mdm_declaration_revisions activation_revision ON activation_revision.id = activation.current_revision_id AND activation_revision.declaration_id = activation.id
    WHERE act.enrolment_id = a.enrolment_id
      AND jsonb_typeof(activation_revision.payload -> 'StandardConfigurations') = 'array'
      AND activation_revision.payload -> 'StandardConfigurations' ? h.identifier)) AS unactivated
  FROM heads h
  JOIN intended a ON a.declaration_id = h.id
  LEFT JOIN mdm_declaration_assignments materialised USING (declaration_id,enrolment_id)
  LEFT JOIN reported rep ON materialised.id IS NOT NULL AND rep.enrolment_id = a.enrolment_id AND rep.report_key = h.report_key AND rep.identifier = h.identifier`

const declarationIntentSQL = `
  , standing AS MATERIALIZED (
    SELECT r.declaration_id, a.id, a.selector_platform
    FROM mdm_layer_assignments a
    JOIN mdm_layer_assignment_revisions claim ON claim.assignment_id=a.id AND claim.revision=a.current_revision AND claim.state='claim'
    JOIN mdm_declaration_revisions r ON r.id=claim.declaration_revision_id
    JOIN heads h ON h.id=r.declaration_id
    WHERE a.authoring_kind='native-declaration' AND a.selector_kind='all-devices'
  ), active AS MATERIALIZED (
    SELECT e.id, d.platform, d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
    WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
      AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
  ), intended AS (
    SELECT a.declaration_id, a.enrolment_id FROM mdm_declaration_assignments a JOIN heads h ON h.id=a.declaration_id
    WHERE NOT $5::boolean OR a.standing_assignment_id IS NULL
    UNION
    SELECT declaration_id,enrolment_id FROM unnest($3::uuid[], $4::uuid[]) AS eligible(declaration_id,enrolment_id)
    UNION
    SELECT h.id, target.enrolment_id FROM mdm_cohort_target_heads target
    JOIN active e ON e.id=target.enrolment_id AND e.authentication_generation=target.authentication_generation
    JOIN mdm_cohort_desired_revisions revision ON revision.id=target.effective_revision_id
    JOIN heads h ON h.id=(revision.body ->> 'declarationId')::uuid
    WHERE target.desired_present
  )`

// The ORDER BY ranks mirror DeclarationWorst and ProfileWorst so each family
// is truncated AFTER ordering worst first: a FAIL is never dropped behind OK
// rows. Keep them in step with the Go roll-up; the profile family's partial
// ordering is pinned by TestMDMBuilderLibraryKeepsFailuresWhenPartial.
const declarationRankSQL = `CASE WHEN fail > 0 THEN 0 WHEN warn > 0 OR unactivated > 0 THEN 1 WHEN total > 0 THEN 2 ELSE 3 END`
const profileRankSQL = `CASE WHEN fail > 0 THEN 0 WHEN warn > 0 OR withdrawing > 0 THEN 1 WHEN total > 0 THEN 2
      WHEN ever_assigned > 0 AND layer_groups = 0 AND layer_devices = 0 AND standing_platforms IS NULL THEN 4 ELSE 3 END`

// operatorDeclarationPredicate is the one place this package names the
// declaration origin "operator" (an origin vocabulary word, not a role), so
// the BMC-0106 role-name inventory has a single, reviewed site.
func operatorDeclarationPredicate() string { return `d.origin = 'operator' AND d.archived_at IS NULL` }

const reportKeySQL = DeclarationReportKeySQL

// Scope narrows library, search and revision reads to profiles, declarations
// and revisions assigned to at least one visible device when Restricted is true.
type Scope struct {
	Restricted bool
	UserID     uuid.UUID
	Qualified  []uuid.UUID
}

// ReadLibrary returns the library without group names in the caller's read-only transaction.
func ReadLibrary(ctx context.Context, tx pgx.Tx, now time.Time) (Library, error) {
	return readLibrary(ctx, tx, now, false, "", nil, Scope{})
}

// ReadLibraryWithGroupNames additionally projects group names. The caller must
// have verified the browser's group read capability in the same transaction.
func ReadLibraryWithGroupNames(ctx context.Context, tx pgx.Tx, now time.Time) (Library, error) {
	return readLibrary(ctx, tx, now, true, "", nil, Scope{})
}

// ReadLibraryEntry returns the current entry by ID, even outside the browse cap.
// The caller must separately authorise inclusion of group names.
func ReadLibraryEntry(ctx context.Context, tx pgx.Tx, now time.Time, includeGroupNames bool, id string) (Library, error) {
	return readLibrary(ctx, tx, now, includeGroupNames, id, nil, Scope{})
}

// ReadLibraryWithStandingAudience includes intended standing declaration targets
// using the manifest's admission reader in the same installation snapshot.
func ReadLibraryWithStandingAudience(ctx context.Context, tx pgx.Tx, now time.Time, includeGroupNames bool, id string, audience func(context.Context, pgx.Tx, string) (map[uuid.UUID][]uuid.UUID, error)) (Library, error) {
	return readLibrary(ctx, tx, now, includeGroupNames, id, audience, Scope{})
}

// ReadLibraryScoped is ReadLibraryWithStandingAudience filtered to items and
// counts visible under scope.
func ReadLibraryScoped(ctx context.Context, tx pgx.Tx, now time.Time, includeGroupNames bool, id string, audience func(context.Context, pgx.Tx, string) (map[uuid.UUID][]uuid.UUID, error), scope Scope) (Library, error) {
	return readLibrary(ctx, tx, now, includeGroupNames, id, audience, scope)
}

func readLibrary(ctx context.Context, tx pgx.Tx, now time.Time, includeGroupNames bool, id string, audience func(context.Context, pgx.Tx, string) (map[uuid.UUID][]uuid.UUID, error), scope Scope) (Library, error) {
	var entryID any
	if id != "" {
		entryID = id
	}
	var scopeUser any
	var scopeQualified any
	if scope.Restricted {
		scopeUser = scope.UserID
		scopeQualified = scope.Qualified
	}
	var standingDeclarations, standingEnrolments []uuid.UUID
	if audience != nil {
		admitted, err := audience(ctx, tx, id)
		if err != nil {
			return Library{}, ErrUnavailable
		}
		for declaration, enrolments := range admitted {
			for _, enrolment := range enrolments {
				standingDeclarations = append(standingDeclarations, declaration)
				standingEnrolments = append(standingEnrolments, enrolment)
			}
		}
	}
	result := Library{Status: "empty", ReadAt: now.UTC(), Items: []LibraryItem{}}
	partial := false
	declarations, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
    SELECT fleet, group_id FROM public.access_rows($6::uuid, $7::uuid[], false, NULL::uuid[]) WHERE $8::boolean
  ), visible_enrolments AS MATERIALIZED (
    SELECT DISTINCT e.id
    FROM mdm_enrolments e
    WHERE $8::boolean AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
      AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
      AND (
        EXISTS (SELECT 1 FROM access_scope WHERE fleet)
        OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=e.id)
        OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id)
      )
  ), heads AS (
    SELECT d.id, d.identifier, d.display_name, d.declaration_class, d.declaration_type, r.id AS revision_id, r.server_token, r.created_at,
      (SELECT count(*) FROM mdm_declaration_revisions x WHERE x.declaration_id = d.id) AS revision_count,
      `+reportKeySQL+` AS report_key
    FROM mdm_declarations d
    JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
    WHERE `+operatorDeclarationPredicate()+` AND ($2::uuid IS NULL OR d.id = $2)
  )`+declarationIntentSQL+`, scoped_intended AS (
    SELECT declaration_id, enrolment_id FROM intended
    WHERE NOT $8::boolean OR enrolment_id IN (SELECT id FROM visible_enrolments)
  ), reported AS MATERIALIZED (`+reportedSQL+`), targets AS (`+scopedDeclarationTargetsSQL+`), rolled AS (
    SELECT h.id, h.identifier, h.display_name, h.declaration_class, h.declaration_type, h.revision_id, h.created_at, h.revision_count,
      count(t.id) AS total, count(t.id) FILTER (WHERE t.state = 'matched') AS ok,
      count(t.id) FILTER (WHERE t.state IN ('pending', 'stale-token', 'inactive')) AS warn,
      count(t.id) FILTER (WHERE t.state = 'invalid') AS fail,
      count(t.id) FILTER (WHERE t.unactivated) AS unactivated
    FROM heads h LEFT JOIN targets t ON t.id = h.id
    GROUP BY h.id, h.identifier, h.display_name, h.declaration_class, h.declaration_type, h.revision_id, h.created_at, h.revision_count
  )
  SELECT id::text, identifier, display_name, declaration_class, declaration_type, revision_id::text, created_at, revision_count, total, ok, warn, fail, unactivated,
    (SELECT array_agg(DISTINCT COALESCE(s.selector_platform,'supported') ORDER BY COALESCE(s.selector_platform,'supported')) FROM standing s WHERE s.declaration_id=rolled.id)
  FROM rolled
  WHERE NOT $8::boolean OR total > 0
  ORDER BY `+declarationRankSQL+`, identifier, id LIMIT $1`, MaximumLibraryItems+1, entryID, standingDeclarations, standingEnrolments, audience != nil, scopeUser, scopeQualified, scope.Restricted)
	if err != nil {
		return Library{}, ErrUnavailable
	}
	for declarations.Next() {
		item := LibraryItem{Kind: "declaration", PayloadTypes: []string{}}
		var declarationType string
		if err := declarations.Scan(&item.ID, &item.Identifier, &item.Name, &item.Class, &declarationType, &item.RevisionID, &item.UpdatedAt, &item.RevisionCount, &item.Targets.Total, &item.Targets.OK, &item.Targets.Warn, &item.Targets.Fail, &item.Targets.Unactivated, &item.StandingPlatforms); err != nil {
			declarations.Close()
			return Library{}, ErrUnavailable
		}
		item.Type = &declarationType
		item.UpdatedAt = item.UpdatedAt.UTC()
		item.Worst = DeclarationWorst(item.Targets)
		result.Items = append(result.Items, item)
	}
	declarations.Close()
	if declarations.Err() != nil {
		return Library{}, ErrUnavailable
	}
	if len(result.Items) > MaximumLibraryItems {
		result.Items = result.Items[:MaximumLibraryItems]
		partial = true
	}
	declarationCount := len(result.Items)

	var profiles pgx.Rows
	if !scope.Restricted {
		profiles, err = tx.Query(ctx, `WITH heads AS (
    SELECT DISTINCT ON (p.profile_identifier) p.id, p.profile_identifier, p.display_name, p.payload_types, p.created_at,
      CASE p.source WHEN 'editor_pppc' THEN 'pppc' WHEN 'editor_filevault' THEN 'filevault' WHEN 'editor_sysext' THEN 'sysext' ELSE '' END AS editor_kind,
      library.revision::bigint AS library_revision
    FROM mdm_profiles p
    LEFT JOIN mdm_profile_library_revisions library ON library.profile_id = p.id
    WHERE p.source <> 'layer_compiled' AND p.archived_at IS NULL
      AND (library.profile_id IS NOT NULL OR NOT EXISTS (
        SELECT 1 FROM mdm_profile_library_revisions x WHERE x.profile_identifier = p.profile_identifier))
      AND ($3::uuid IS NULL OR p.profile_identifier = (SELECT profile_identifier FROM mdm_profiles WHERE id = $3))
    ORDER BY p.profile_identifier, library.revision DESC NULLS LAST, p.created_at DESC, p.id DESC
  )`+profileTargetsSQL+`
  SELECT id::text, profile_identifier, display_name, payload_types, created_at, editor_kind, revision_count, library_revision,
    total, ok, warn, fail, withdrawing, ever_assigned, layer_groups, layer_devices, group_names, group_ids, standing_platforms
  FROM projected ORDER BY `+profileRankSQL+`, profile_identifier, id LIMIT $1`, MaximumLibraryItems+1, includeGroupNames, entryID, standingMacPayloadExclusions, standingIOSPayloadExclusions)
	} else {
		profiles, err = tx.Query(ctx, scopedProfilesLibrarySQL+`
  SELECT id::text, profile_identifier, display_name, payload_types, created_at, editor_kind, revision_count, library_revision,
    total, ok, warn, fail, withdrawing, ever_assigned, layer_groups, layer_devices, group_names, group_ids, standing_platforms
  FROM projected
  WHERE total > 0
  ORDER BY `+profileRankSQL+`, profile_identifier, id LIMIT $1`, MaximumLibraryItems+1, includeGroupNames, entryID, standingMacPayloadExclusions, standingIOSPayloadExclusions, scopeUser, scopeQualified)
	}
	if err != nil {
		return Library{}, ErrUnavailable
	}
	for profiles.Next() {
		item := LibraryItem{Kind: "profile", Class: "profile"}
		var name string
		var everAssigned int64
		var layer LayerAssignments
		if err := profiles.Scan(&item.ID, &item.Identifier, &name, &item.PayloadTypes, &item.UpdatedAt, &item.EditorKind, &item.RevisionCount, &item.LibraryRevision, &item.Targets.Total, &item.Targets.OK, &item.Targets.Warn, &item.Targets.Fail, &item.Targets.Withdrawing, &everAssigned, &layer.Groups, &layer.Devices, &layer.GroupNames, &layer.GroupIDs, &item.StandingPlatforms); err != nil {
			profiles.Close()
			return Library{}, ErrUnavailable
		}
		item.RevisionID = item.ID
		if name != "" {
			item.Name = &name
		}
		if item.PayloadTypes == nil {
			item.PayloadTypes = []string{}
		}
		item.UpdatedAt = item.UpdatedAt.UTC()
		item.LayerAssignments = &layer
		item.Worst = ProfileWorst(item.Targets, everAssigned, layer, len(item.StandingPlatforms) > 0)
		result.Items = append(result.Items, item)
	}
	profiles.Close()
	if profiles.Err() != nil {
		return Library{}, ErrUnavailable
	}
	if len(result.Items)-declarationCount > MaximumLibraryItems {
		result.Items = result.Items[:declarationCount+MaximumLibraryItems]
		partial = true
	}
	SortLibrary(result.Items)
	switch {
	case partial:
		result.Status = "partial"
	case len(result.Items) > 0:
		result.Status = "complete"
	}
	return result, nil
}

// SortLibrary orders worst first, then by identifier, kind and id.
func SortLibrary(items []LibraryItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if left, right := worstRank(items[i].Worst), worstRank(items[j].Worst); left != right {
			return left < right
		}
		if items[i].Identifier != items[j].Identifier {
			return items[i].Identifier < items[j].Identifier
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].ID < items[j].ID
	})
}
