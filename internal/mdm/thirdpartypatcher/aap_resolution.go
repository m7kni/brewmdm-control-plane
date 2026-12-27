package thirdpartypatcher

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// AssignmentSnapshot resolves desired scope, not eligibility or applied state.
type AssignmentSnapshot struct {
	OptedIn     bool                `json:"optedIn"`
	Assignments []AssignmentSummary `json:"assignments"`
	Macs        []AssignmentMac     `json:"macs"`
	Truncated   bool                `json:"truncated"`
}

// AssignmentSummary keeps stale and legacy rows visible for withdrawal.
type AssignmentSummary struct {
	ID                string `json:"id"`
	TargetKind        string `json:"targetKind"`
	TargetID          string `json:"targetId"`
	Name              string `json:"name"`
	Effect            string `json:"effect"`
	PublicationPolicy string `json:"publicationPolicy"`
	ContentSHA256     string `json:"contentSha256"`
	NeedsReview       bool   `json:"needsReview"`
	// Settings are the reviewed choices, empty where App Auto-Patch keeps its
	// own defaults.
	Settings AppAutoPatchSettings `json:"settings"`
	// DeliveryReady means that the reviewed definition files are published from
	// an approved package, and neither it nor the installer has been retired.
	// Until then the assignment records consent only.
	DeliveryReady bool `json:"deliveryReady"`
	// ActiveMacs counts the target's current Macs in the snapshot's Mac list, so
	// it is a lower bound when that list is truncated.
	ActiveMacs int `json:"activeMacs"`
}

// AssignmentMac is one current Mac, regardless of how many scopes matched.
type AssignmentMac struct {
	EnrolmentID   string `json:"enrolmentId"`
	DeviceName    string `json:"deviceName"`
	State         string `json:"state"`
	ContentSHA256 string `json:"contentSha256"`
	// What the rollout last recorded for this Mac's current enrolment, empty
	// before its first visit. It is a server decision, not device evidence.
	RolloutState  string `json:"rolloutState"`
	RolloutReason string `json:"rolloutReason"`
	// RolloutFailure is the Mac's own error behind a reason that says an install
	// failed, nil when the Mac gave none.
	RolloutFailure       *RolloutFailure `json:"rolloutFailure"`
	ObservedInstallation string          `json:"observedInstallation"`
	// InstalledBuild is the patcher build in the Mac's latest usable app
	// inventory, empty when it showed none.
	InstalledBuild string `json:"installedBuild"`
	// PatcherLeftBehind means that this server sent the patcher to the Mac
	// earlier, the Mac's latest app list still shows it, and this server keeps no
	// preferences on the Mac.
	PatcherLeftBehind bool `json:"patcherLeftBehind"`
	// What the Mac's own latest reading shows for the reviewed definition files
	// last sent to it, empty before a package is sent. Only the reviewed
	// locations are read, so this never says that no other file is there.
	DefinitionFiles           string     `json:"definitionFiles"`
	DefinitionFilesObservedAt *time.Time `json:"definitionFilesObservedAt"`
	// DefinitionFilesCurrent is false for a reading too old to act on.
	DefinitionFilesCurrent bool `json:"definitionFilesCurrent"`
}

type storedAssignment struct {
	AssignmentSummary
	release, installer, preferences string
	ignore                          bool
	titles                          []reviewedTitle
}

func (a storedAssignment) accepts(p AppAutoPatchPreview) bool {
	if a.ContentSHA256 == "" || a.release != p.Release || a.installer != p.InstallerSHA256 || !slices.Equal(a.titles, reviewBindings(p.Titles)) {
		return false
	}
	switch a.PublicationPolicy {
	case "fixed":
		return a.ContentSHA256 == p.ContentSHA256 && a.preferences == p.Preferences.SHA256 && a.ignore == p.IgnoreExternalDrives
	case "follow-published":
		// Only preferences can float. Replay the current definition manifest
		// with the original preference digest, so adding, changing or dropping
		// reviewed bytes cannot promote a previous planning assignment.
		p.Preferences.SHA256 = a.preferences
		return a.ContentSHA256 == p.contentDigest()
	default:
		return false
	}
}

// Existing Audacity assignments still name their three-file package. Only
// replay that exact review here, never when recording a new assignment.
func (a storedAssignment) replay(p AppAutoPatchPreview) (AppAutoPatchPreview, bool) {
	if a.accepts(p) {
		return p, true
	}
	legacy := LegacyDefinitionSource()
	if len(p.Titles) != 1 || p.definitions == nil || p.definitions.CanonicalLabel != legacy.CanonicalLabel || !p.definitions.SameSource(CurrentDefinitionSource()) {
		return AppAutoPatchPreview{}, false
	}
	p.definitions = &legacy
	p.ContentSHA256 = p.contentDigest()
	return p, a.accepts(p)
}

// Within one snapshot, identical review inputs need only one catalogue read,
// even for many direct enrolments. The cache never spans transactions.
func (s *Service) resolveContent(ctx context.Context, tx pgx.Tx, a storedAssignment, cache map[string]AppAutoPatchPreview) (string, error) {
	if a.Effect == "exclude" || a.ContentSHA256 == "" {
		return "", nil
	}
	if p, ok := cache[a.ContentSHA256]; ok && a.ignore == p.IgnoreExternalDrives && a.accepts(p) {
		return p.ContentSHA256, nil
	}
	input := AppAutoPatchPreviewInput{Release: a.release, IgnoreExternalDrives: &a.ignore, Settings: a.Settings}
	for _, title := range a.titles {
		input.Titles = append(input.Titles, title.AppAutoPatchSelection)
	}
	p, err := s.currentReview(ctx, tx, input)
	if errors.Is(err, ErrPreviewChanged) || errors.Is(err, ErrInvalid) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	p, ok := a.replay(p)
	if !ok {
		return "", nil
	}
	cache[a.ContentSHA256] = p
	return p.ContentSHA256, nil
}

// The digest of the preferences identifies every choice in them, so any
// publication of the same bytes holds the settings that were reviewed.
const liveAssignmentSQL = `SELECT a.id::text,a.target_kind,coalesce(a.group_id,a.enrolment_id)::text,coalesce(g.name,''),a.effect,coalesce(a.publication_policy,''),
 coalesce(encode(a.reviewed_content_sha256,'hex'),''),coalesce(a.reviewed_release,''),coalesce(encode(a.reviewed_installer_sha256,'hex'),''),
 coalesce(encode(a.reviewed_preferences_sha256,'hex'),''),coalesce(a.ignore_external_drives,false),coalesce(a.reviewed_titles,'[]'::jsonb),
 a.effect='include' AND EXISTS (SELECT 1 FROM third_party_patcher_profile_publications p
  JOIN mdm_package_catalogue_revisions f ON f.id=p.definition_revision_id AND f.retired_at IS NULL
  JOIN mdm_package_catalogue_items fi ON fi.id=f.item_id AND fi.retired_at IS NULL
  JOIN mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id AND r.retired_at IS NULL
  JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.retired_at IS NULL
  WHERE p.definition_revision_id=a.definition_revision_id
  AND p.ignore_all_sha256=a.ignore_all_sha256 AND p.reviewed_content_sha256=a.reviewed_content_sha256 AND p.labels_sha256=a.reviewed_labels_sha256)
,
 coalesce((SELECT v.settings->'preferences' FROM third_party_patcher_profile_publications p
  JOIN third_party_patcher_profile_revisions v ON v.revision=p.revision
  WHERE sha256(p.preferences_profile)=a.reviewed_preferences_sha256 AND p.catalogue_release=a.reviewed_release
  AND v.settings ? 'preferences' LIMIT 1),'{}'::jsonb)
 FROM third_party_patcher_rollout_assignments a LEFT JOIN device_groups g ON g.id=a.group_id WHERE a.withdrawn_at IS NULL`

// coveringSQL reads the live assignments that cover the Mac $1, exclusions
// included, and coveringIncludesSQL only the includes.
var coveringSQL = liveAssignmentSQL + ` AND ` + strings.ReplaceAll(observation.StandingCatalogueEnrolmentCoverage, "$2", "$1")
var coveringIncludesSQL = coveringSQL + ` AND a.effect='include'`

func readLiveAssignments(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]storedAssignment, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (storedAssignment, error) {
		var a storedAssignment
		err := row.Scan(&a.ID, &a.TargetKind, &a.TargetID, &a.Name, &a.Effect, &a.PublicationPolicy, &a.ContentSHA256, &a.release, &a.installer, &a.preferences, &a.ignore, &a.titles, &a.DeliveryReady, &a.Settings)
		return a, err
	})
}

// NeedsReviewTx reports whether an assignment that covers the Mac needs a new
// review: this server would now show other content than was reviewed, for example
// after an upgrade. It is the check that Assignments shows. While it holds,
// nothing new is sent to the Mac.
func (s *Service) NeedsReviewTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	if !s.ready(ctx) {
		return true, ErrUnavailable
	}
	covering, err := readLiveAssignments(ctx, tx, coveringIncludesSQL, enrolment)
	if err != nil {
		return true, err
	}
	cache := make(map[string]AppAutoPatchPreview)
	for _, a := range covering {
		if content, err := s.resolveContent(ctx, tx, a, cache); err != nil || content == "" {
			return true, err
		}
	}
	return false, nil
}

// Assignments reads consent, opt-in, current bindings and membership at a
// single snapshot. Deduplicate identical intent, never choose between different
// content by row order. Exclusions take priority over all includes.
func (s *Service) Assignments(ctx context.Context, session auth.Session) (AssignmentSnapshot, error) {
	if !s.ready(ctx) {
		return AssignmentSnapshot{}, ErrUnavailable
	}
	out := AssignmentSnapshot{Assignments: []AssignmentSummary{}, Macs: []AssignmentMac{}}
	err := s.read(ctx, session, func(tx pgx.Tx, now time.Time) error {
		if err := requireAppAutoPatchTargetRead(ctx, tx, session, now, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		settings := runtimesettings.NewStore(s.pool, runtimesettings.Shipped)
		var err error
		out.OptedIn, err = runtimesettings.AppAutoPatchRolloutOptIn.Get(ctx, settings.InTx(tx))
		if err != nil {
			return err
		}
		live, err := readLiveAssignments(ctx, tx, liveAssignmentSQL+` ORDER BY a.created_at,a.id`)
		if err != nil {
			return err
		}
		matches := make(map[string]string, len(live))
		position := make(map[string]int, len(live))
		cache := make(map[string]AppAutoPatchPreview)
		for _, a := range live {
			content, err := s.resolveContent(ctx, tx, a, cache)
			if err != nil {
				return err
			}
			a.NeedsReview = a.Effect == "include" && content == ""
			if a.Effect == "exclude" {
				content = "excluded"
			}
			matches[a.ID] = content
			position[a.ID] = len(out.Assignments)
			out.Assignments = append(out.Assignments, a.AssignmentSummary)
		}
		// A Mac whose assignment ended stays listed while its withdrawal runs, and
		// for a month after it completed. Limit complete Macs, not individual matches. Never drop an exclusion
		// from the last Mac in a partial result.
		rows, err := tx.Query(ctx, `WITH live AS (
 SELECT a.id,a.enrolment_id,a.group_id,g.current_revision FROM third_party_patcher_rollout_assignments a
 LEFT JOIN device_groups g ON g.id=a.group_id WHERE a.withdrawn_at IS NULL
 ), left_behind AS (`+leftBehindSQL+`
 ), members AS (
 SELECT id,enrolment_id FROM live WHERE enrolment_id IS NOT NULL
 UNION SELECT l.id,m.enrolment_id FROM live l JOIN device_group_enrolment_memberships m ON m.group_id=l.group_id AND m.revision=l.current_revision
 UNION SELECT l.id,e.id FROM live l JOIN device_group_memberships m ON m.group_id=l.group_id AND m.revision=l.current_revision
 JOIN managed_endpoints ep ON ep.id=m.endpoint_id AND ep.status='active'
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=ep.id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=ep.id AND other.id<>c.id AND other.status IN ('verified','high'))
 UNION SELECT NULL::uuid,s.enrolment_id FROM third_party_patcher_enrolment_states s JOIN mdm_enrolments e ON e.id=s.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=s.authentication_generation
 WHERE s.custody<>'none' OR s.withdrawn_at>$2::timestamptz-interval '30 days'
 UNION SELECT NULL::uuid,id FROM left_behind
 ) SELECT e.id::text,array_agg(m.id::text) FILTER (WHERE m.id IS NOT NULL),coalesce(max(s.decision_state),''),coalesce(max(s.refusal_code),''),coalesce(max(s.observed_installation),''),coalesce(max(s.observed_installer_version),''),e.id IN (SELECT id FROM left_behind) FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
 LEFT JOIN third_party_patcher_enrolment_states s ON s.enrolment_id=e.id AND s.authentication_generation=d.authentication_generation
 WHERE e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
 GROUP BY e.id ORDER BY e.id LIMIT $1`, s.limits.TargetPreviewItems+1, now, aaprelease.Pinned().BundleIdentifier)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, state, reason, observed, build string
			var ids []string
			var leftBehind bool
			if err := rows.Scan(&id, &ids, &state, &reason, &observed, &build, &leftBehind); err != nil {
				return err
			}
			if len(out.Macs) == s.limits.TargetPreviewItems {
				out.Truncated = true
				break
			}
			for _, key := range ids {
				out.Assignments[position[key]].ActiveMacs++
			}
			mac := resolveMac(id, ids, matches, out.OptedIn)
			mac.record(state, reason, observed, build, leftBehind)
			out.Macs = append(out.Macs, mac)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if err := showRolloutFailures(ctx, tx, out.Macs); err != nil {
			return err
		}
		if err := showDefinitionFiles(ctx, tx, out.Macs, now); err != nil {
			return err
		}
		return nameAssignments(ctx, tx, out.Assignments, out.Macs)
	})
	if err != nil {
		return AssignmentSnapshot{}, err
	}
	return out, nil
}

// leftBehindSQL finds current Macs that still report a patcher this server sent,
// with no preferences from this server: enrolling again removes them, and a
// withdrawal removes them once the patcher no longer counts as this server's.
// An installer counts as sent when the Mac answered it or it is still on record
// as having left, under any enrolment of the same device channel. Only an app
// list acknowledged since the Mac last enrolled counts. $3 is the patcher's
// bundle identifier.
const leftBehindSQL = `
 SELECT e.id FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
 WHERE e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND EXISTS (SELECT 1 FROM mdm_enrolments past
  JOIN mdm_enterprise_application_deliveries x ON x.enrolment_id=past.id AND x.patcher_publication IS NOT NULL AND x.definition_delivery_id IS NULL
  WHERE past.device_channel_id=e.device_channel_id AND (x.acknowledged_at IS NOT NULL OR x.verification_state='installed'
   OR EXISTS (SELECT 1 FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=x.enrolment_id
    WHERE c.command_uuid=x.command_uuid AND q.sent_at IS NOT NULL AND q.state<>'failed')))
 AND NOT EXISTS (SELECT 1 FROM third_party_patcher_enrolment_states s WHERE s.enrolment_id=e.id
  AND s.authentication_generation=d.authentication_generation AND s.custody<>'none')
 AND EXISTS (SELECT 1 FROM mdm_inventory_facts f
  JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=f.command_id AND q.state='acknowledged'
  WHERE f.enrolment_id=e.id AND f.request_type='InstalledApplicationList'
  AND f.path LIKE 'InstalledApplicationList/InstalledApplicationList/%/Identifier' AND f.value=to_jsonb($3::text))`

// record adds the rollout's last decision. The rollout stops visiting a Mac once
// it lets it go, so a patcher left behind can be newer than that decision.
func (mac *AssignmentMac) record(state, reason, observed, build string, leftBehind bool) {
	mac.RolloutState, mac.RolloutReason, mac.ObservedInstallation, mac.InstalledBuild = state, reason, observed, build
	if leftBehind {
		mac.PatcherLeftBehind, mac.ObservedInstallation, mac.InstalledBuild = true, "independent", ""
	}
}

func resolveMac(id string, ids []string, matches map[string]string, optedIn bool) AssignmentMac {
	mac := AssignmentMac{EnrolmentID: id}
	if len(ids) == 0 {
		mac.State = "unassigned"
		return mac
	}
	contents := map[string]bool{}
	for _, key := range ids {
		contents[matches[key]] = true
	}
	switch {
	case contents["excluded"]:
		mac.State = "excluded"
	case !optedIn:
		mac.State = "rollout-disabled"
	case contents[""]:
		mac.State = "review-required"
	case len(contents) > 1:
		mac.State = "conflict"
	default:
		mac.State = "assigned"
		mac.ContentSHA256 = matches[ids[0]]
	}
	return mac
}

func nameAssignments(ctx context.Context, tx pgx.Tx, assignments []AssignmentSummary, macs []AssignmentMac) error {
	ids := make([]string, 0, len(assignments)+len(macs))
	for _, a := range assignments {
		if a.TargetKind == "enrolment" {
			ids = append(ids, a.TargetID)
		}
	}
	for _, mac := range macs {
		ids = append(ids, mac.EnrolmentID)
	}
	slices.Sort(ids)
	display, err := inventory.ReadEnrolmentDisplay(ctx, tx, slices.Compact(ids))
	if err != nil {
		return err
	}
	for i := range assignments {
		if assignments[i].TargetKind == "enrolment" {
			assignments[i].Name = displayMacName(display[assignments[i].TargetID])
		}
	}
	for i := range macs {
		macs[i].DeviceName = displayMacName(display[macs[i].EnrolmentID])
	}
	return nil
}

func displayMacName(display inventory.EnrolmentDisplay) string {
	if display.DeviceName != nil {
		if name := strings.TrimSpace(*display.DeviceName); name != "" {
			return name
		}
	}
	if display.LogicalName != nil {
		if name := strings.TrimSpace(*display.LogicalName); name != "" {
			return name
		}
	}
	return ""
}
