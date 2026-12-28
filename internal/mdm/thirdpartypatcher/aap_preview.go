package thirdpartypatcher

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// AppAutoPatchPreviewRelease is the build whose settings have been reviewed.
// It must not follow installer repins until the new build's settings are reviewed.
const AppAutoPatchPreviewRelease = "4.1.0-160"

const appAutoPatchPreferenceDomain = "xyz.techitout.appAutoPatch"

// appAutoPatchReplacementNotice tells the reviewer what the pinned package's
// postinstall does to a 3.x install. That version is a script, so no app
// inventory shows it. The rollout holds a Mac whose background task status
// lists it, and cannot check a Mac that has not reported that. The content
// digest covers this text: an assignment reviewed against other wording needs a
// new review, and nothing new is sent until it has one.
const appAutoPatchReplacementNotice = "If a Mac has the older script-based App Auto-Patch 3.x, installing this release removes it and its settings. " +
	"BrewMDM sends nothing to a Mac whose background task report lists 3.x. " +
	"The app inventory does not show 3.x, so a Mac that has not reported its background tasks cannot be checked. " +
	"On such a Mac the ignore-all preferences stop it updating other titles as soon as they reach the Mac. " +
	"It can still update titles that its own settings list as required or optional, and its other settings still apply."

// AppAutoPatchPreviewInput is an unsaved draft. No group means no targets; a
// missing boolean is not a choice to write false.
type AppAutoPatchPreviewInput struct {
	Release              string                  `json:"release"`
	IgnoreExternalDrives *bool                   `json:"ignoreExternalDrives"`
	Settings             AppAutoPatchSettings    `json:"settings,omitzero"`
	GroupID              *string                 `json:"groupId,omitempty"`
	Titles               []AppAutoPatchSelection `json:"titles,omitempty"`
}

// AppAutoPatchSelection pairs a catalogue item with the label the operator saw.
type AppAutoPatchSelection struct {
	ItemID       string `json:"itemId"`
	PatcherLabel string `json:"patcherLabel"`
}

// AppAutoPatchTitle describes a live binding for planning only. This read
// approves no label for delivery.
type AppAutoPatchTitle struct {
	ItemID                 string  `json:"itemId"`
	DisplayName            string  `json:"displayName"`
	PatcherLabel           string  `json:"patcherLabel"`
	TargetBundleIdentifier string  `json:"targetBundleIdentifier"`
	PublisherTeamID        string  `json:"publisherTeamId"`
	Install                Install `json:"install"`
}

// AppAutoPatchPreview ties a preferences digest and an optional roster snapshot
// to the pinned build. It exposes no profile bytes or authority to deliver them.
type AppAutoPatchPreview struct {
	Release              string                    `json:"release"`
	InstallerSHA256      string                    `json:"installerSha256"`
	ContentSHA256        string                    `json:"contentSha256"`
	IgnoreExternalDrives bool                      `json:"ignoreExternalDrives"`
	Settings             AppAutoPatchSettings      `json:"settings"`
	Preferences          AppAutoPatchProfileDigest `json:"preferences"`
	Scope                *AppAutoPatchPreviewScope `json:"scope"`
	Titles               []AppAutoPatchTitle       `json:"titles"`
	ReplacementNotice    string                    `json:"replacementNotice"`
	// Approvals says what both sets of preferences also approve on the Mac.
	Approvals []string `json:"approvals"`
	// TitlePreferencesSHA256 identifies the preferences that let the reviewed
	// title be updated, sent once App Auto-Patch is installed. It is empty when
	// the selection has no reviewed definitions: then no title is ever updated.
	TitlePreferencesSHA256 string `json:"titlePreferencesSha256"`
	definitions            *DefinitionPayload
}

// AppAutoPatchProfileDigest identifies the exact in-memory preferences output.
type AppAutoPatchProfileDigest struct {
	Domain     string `json:"domain"`
	Identifier string `json:"identifier"`
	SHA256     string `json:"sha256"`
}

// AppAutoPatchPreviewScope identifies the current group revision read by the
// preview. Members are candidates for planning, not admitted devices.
type AppAutoPatchPreviewScope struct {
	GroupID  string                      `json:"groupId"`
	Revision int64                       `json:"revision"`
	AsOf     time.Time                   `json:"asOf"`
	Macs     []AppAutoPatchPreviewTarget `json:"macs"`
}

// AppAutoPatchPreviewTarget identifies one active Mac device enrolment. Its
// optional name comes from DeviceInformation, not from assignment intent.
type AppAutoPatchPreviewTarget struct {
	EnrolmentID string `json:"enrolmentId"`
	DeviceName  string `json:"deviceName"`
}

// PreviewAppAutoPatch renders restrictive preferences and reads the proposed
// group and catalogue titles in one authorised read snapshot. It never creates a rollout or checks
// the prerequisites for starting the patcher.
func (s *Service) PreviewAppAutoPatch(ctx context.Context, session auth.Session, input AppAutoPatchPreviewInput) (AppAutoPatchPreview, error) {
	if !s.ready(ctx) {
		return AppAutoPatchPreview{}, ErrUnavailable
	}
	pin := aaprelease.Pinned()
	var scope *AppAutoPatchPreviewScope
	titles := []AppAutoPatchTitle{}
	err := s.read(ctx, session, func(tx pgx.Tx, now time.Time) error {
		if input.Release == "" || input.IgnoreExternalDrives == nil {
			return ErrInvalid
		}
		if input.Release != AppAutoPatchPreviewRelease || input.Release != pin.Version+"-"+pin.Build {
			return &IssuesError{Issues: []Issue{{
				Code: "unsupported-release", Severity: SeverityInvalid, Field: "release", Message: "This server has no reviewed App Auto-Patch settings for that build.",
			}}}
		}
		if input.GroupID == nil && len(input.Titles) == 0 {
			return nil
		}
		if err := requireAppAutoPatchTargetRead(ctx, tx, session, now, input.GroupID != nil); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		if len(input.Titles) > 0 {
			var err error
			titles, err = s.previewCatalogueTitles(ctx, tx, input.Titles, pin)
			if err != nil {
				return err
			}
		}
		if input.GroupID == nil {
			return nil
		}
		group, err := canonicalid.Read(*input.GroupID)
		if err != nil {
			return ErrInvalid
		}
		scope, err = s.appAutoPatchPreviewScope(ctx, tx, group, now)
		return err
	})
	if err != nil {
		return AppAutoPatchPreview{}, err
	}
	return s.renderReview(input, titles, scope)
}

func (s *Service) renderReview(input AppAutoPatchPreviewInput, titles []AppAutoPatchTitle, scope *AppAutoPatchPreviewScope) (AppAutoPatchPreview, error) {
	if issues := input.Settings.check(s.limits); len(issues) > 0 {
		return AppAutoPatchPreview{}, &IssuesError{Issues: issues}
	}
	pin := aaprelease.Pinned()
	definitions, err := reviewSelection(pin, titles)
	if err != nil {
		return AppAutoPatchPreview{}, err
	}
	profile, err := renderAppAutoPatchProfile(*input.IgnoreExternalDrives, input.Settings, definitions != nil, s.limits)
	if err != nil {
		return AppAutoPatchPreview{}, err
	}
	var starts Profile
	if definitions != nil {
		if starts, err = renderAppAutoPatchTitleProfile(*input.IgnoreExternalDrives, input.Settings, definitions.labels(), s.limits); err != nil {
			return AppAutoPatchPreview{}, err
		}
	}
	preview := AppAutoPatchPreview{
		Release: input.Release, InstallerSHA256: pin.SHA256, IgnoreExternalDrives: *input.IgnoreExternalDrives,
		Settings:          input.Settings,
		Preferences:       AppAutoPatchProfileDigest{Domain: appAutoPatchPreferenceDomain, Identifier: profile.Identifier, SHA256: profile.SHA256},
		Scope:             scope,
		Titles:            titles,
		ReplacementNotice: appAutoPatchReplacementNotice,
		Approvals:         slices.Clone(appAutoPatchApprovals),
		definitions:       definitions,
	}
	preview.TitlePreferencesSHA256 = starts.SHA256
	preview.ContentSHA256 = preview.contentDigest()
	return preview, nil
}

// contentDigest identifies the reviewed build, preferences, replacement notice and checked bindings.
// The roster and display names can change independently. Sort a copy to preserve
// the operator's selection order in the preview.
func (p AppAutoPatchPreview) contentDigest() string {
	titles := slices.Clone(p.Titles)
	slices.SortFunc(titles, func(a, b AppAutoPatchTitle) int { return strings.Compare(a.ItemID, b.ItemID) })
	fields := []string{
		"brewmdm.app-auto-patch.preview-content/v2", p.Release, p.InstallerSHA256,
		p.Preferences.Domain, p.Preferences.Identifier, p.Preferences.SHA256, p.ReplacementNotice,
	}
	if p.definitions != nil {
		// A planning-only preview must not authorise the new publication
		// step, even when the definition files themselves have not changed.
		// From v3 the consent also lets the title be updated.
		fields = append(fields, "workflow-b/locked-publication/v3", p.definitions.binding(), p.TitlePreferencesSHA256)
	}
	for _, title := range titles {
		fields = append(fields, title.ItemID, title.PatcherLabel, title.TargetBundleIdentifier, title.PublisherTeamID, string(title.Install))
	}
	var encoded []byte
	for _, field := range fields {
		encoded = binary.BigEndian.AppendUint64(encoded, uint64(len(field)))
		encoded = append(encoded, field...)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func requireAppAutoPatchTargetRead(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, withGroup bool) error {
	required := []authz.Capability{authz.FleetRead}
	if withGroup {
		required = append(required, authz.DeviceGroupsRead)
	}
	if session.AgentGrant != nil {
		// Recheck the exact use admitted for operations.read, with extra
		// capabilities on its live issuer rather than a different grant.
		return auth.RequireAgentGrant(ctx, tx, session, ReadCapability, false, required...)
	}
	for _, capability := range required {
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, capability); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) previewCatalogueTitles(ctx context.Context, tx pgx.Tx, selections []AppAutoPatchSelection, pin aaprelease.Release) ([]AppAutoPatchTitle, error) {
	refused := &IssuesError{Issues: []Issue{{
		Code: "invalid-title-binding", Severity: SeverityInvalid, Field: "titles", Message: "Select distinct current patcher titles with matching labels and unambiguous bundle identifiers.",
	}}}
	if len(selections) > s.limits.Titles {
		return nil, refused
	}
	ids := make([]uuid.UUID, len(selections))
	seen := make(map[uuid.UUID]bool, len(selections))
	for i, selection := range selections {
		id, err := canonicalid.Read(selection.ItemID)
		if err != nil || seen[id] || !s.limits.ValidCatalogueLabel(selection.PatcherLabel) {
			return nil, refused
		}
		seen[id] = true
		ids[i] = id
	}
	// A second live item on any delivery route can name the same bundle with
	// different casing. Resolve the whole selection or refuse the preview.
	rows, err := tx.Query(ctx, `WITH selected AS (
 SELECT i.id, i.display_name, i.patcher_label, i.publisher_team_id, i.target_bundle_identifier,
        lower(i.target_bundle_identifier COLLATE "C") AS bundle, requested.ord
 FROM unnest($1::uuid[]) WITH ORDINALITY AS requested(id,ord)
 JOIN mdm_package_catalogue_items i ON i.id=requested.id
 WHERE i.delivery_route='patcher' AND i.retired_at IS NULL AND i.patcher_label IS NOT NULL
), ambiguous AS (
 SELECT lower(target_bundle_identifier COLLATE "C") AS bundle
 FROM mdm_package_catalogue_items
 WHERE retired_at IS NULL AND lower(target_bundle_identifier COLLATE "C") IN (SELECT bundle FROM selected)
 GROUP BY 1 HAVING count(*)>1
)
SELECT s.id::text,s.display_name,s.patcher_label,s.target_bundle_identifier,s.publisher_team_id
 FROM selected s LEFT JOIN ambiguous a USING(bundle)
 WHERE a.bundle IS NULL ORDER BY s.ord`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	titles := make([]AppAutoPatchTitle, 0, len(ids))
	for rows.Next() {
		var title AppAutoPatchTitle
		if err := rows.Scan(&title.ItemID, &title.DisplayName, &title.PatcherLabel, &title.TargetBundleIdentifier, &title.PublisherTeamID); err != nil {
			return nil, err
		}
		expected := selections[len(titles)]
		bundle := title.TargetBundleIdentifier
		if title.ItemID != expected.ItemID || title.PatcherLabel != expected.PatcherLabel || title.PublisherTeamID == "" ||
			!rolloutBundleID(bundle) || strings.EqualFold(bundle, pin.BundleIdentifier) || strings.EqualFold(bundle, pin.InstallerIdentifier) {
			return nil, refused
		}
		title.Install = InstallUpdate
		// Planning reviews historically fold bundle IDs. Delivery must retain
		// the exact spelling that the catalogue and consent guards compare.
		if !refersToReviewedTitle(title) {
			title.TargetBundleIdentifier = strings.ToLower(bundle)
		}
		titles = append(titles, title)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(titles) != len(selections) {
		return nil, refused
	}
	return titles, nil
}

func (s *Service) appAutoPatchPreviewScope(ctx context.Context, tx pgx.Tx, group uuid.UUID, now time.Time) (*AppAutoPatchPreviewScope, error) {
	scope := &AppAutoPatchPreviewScope{GroupID: group.String(), AsOf: now, Macs: []AppAutoPatchPreviewTarget{}}
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1`, group).Scan(&scope.Revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	// Match the catalogue's current-roster semantics: a direct enrolment or
	// an active endpoint with a unique verified binding. Do not infer a
	// binding from a name, serial number, or high confidence alone.
	rows, err := tx.Query(ctx, `WITH members AS (
 SELECT m.enrolment_id FROM device_group_enrolment_memberships m WHERE m.group_id=$1 AND m.revision=$2
 UNION
 SELECT e.id FROM device_group_memberships m
 JOIN managed_endpoints ep ON ep.id=m.endpoint_id AND ep.status='active'
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=ep.id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE m.group_id=$1 AND m.revision=$2
   AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
                   WHERE other.agent_device_id=ep.id AND other.id<>c.id AND other.status IN ('verified','high'))
)
SELECT e.id::text, COALESCE((SELECT f.value #>> '{}' FROM mdm_inventory_facts f
   WHERE f.enrolment_id=e.id AND f.path='DeviceInformation/QueryResponses/DeviceName' AND jsonb_typeof(f.value)='string'),'')
 FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
 WHERE e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
 ORDER BY e.id LIMIT $3`, group, scope.Revision, s.limits.TargetPreviewItems+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var target AppAutoPatchPreviewTarget
		if err := rows.Scan(&target.EnrolmentID, &target.DeviceName); err != nil {
			return nil, err
		}
		scope.Macs = append(scope.Macs, target)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(scope.Macs) > s.limits.TargetPreviewItems {
		return nil, &IssuesError{Issues: []Issue{{
			Code: "group-too-large", Severity: SeverityInvalid, Field: "groupId", Message: "This group has too many Macs to preview completely. Choose a smaller group.",
		}}}
	}
	return scope, nil
}

// Every Mac gets the ignore-all settings first, without any optional labels.
// The direct System payload follows the upstream baseline. The wildcard ignores
// all labels. See https://appautopatch.app/reference/preferences/#ignoredlabels.
func appAutoPatchValues(ignoreExternalDrives bool, settings AppAutoPatchSettings, pinned bool, labels []string) map[string]any {
	values := map[string]any{
		"IgnoreExternalDrives": ignoreExternalDrives,
		"IgnoredLabels":        []any{"*"},
	}
	if pinned {
		values["InstallomatorUpdateDisable"] = true
		values["SelfUpdateMethod"] = "Disabled"
		// A label that a user requires in Settings would otherwise be installed
		// although every label is ignored: the root helper reads those settings.
		values["LockSettings"] = true
	}
	settings.write(values)
	if len(labels) > 0 {
		optional := make([]any, len(labels))
		for i, label := range labels {
			optional[i] = label
		}
		values["OptionalLabels"] = optional
	}
	if settings.UpdateWithoutLogin {
		// Both profiles bind the scheduler to the review. A background
		// pass before activation would delay the first update by hours.
		values["BackgroundPatchClosedAppsScheduler"] = "helperDaemon"
		values["BackgroundPatchClosedAppsEnabled"] = len(labels) > 0
	}
	return values
}

const appAutoPatchPreferences Payload = "app-auto-patch.preferences"

func renderAppAutoPatchProfile(ignoreExternalDrives bool, settings AppAutoPatchSettings, pinned bool, limits Limits) (Profile, error) {
	identifier, _, _ := profileIdentity(appAutoPatchPreferences)
	return build(appAutoPatchPreferences, appAutoPatchPreferenceDomain, "App Auto-Patch preferences",
		appAutoPatchValues(ignoreExternalDrives, settings, pinned, nil), limits, appAutoPatchApprovalPayloads(identifier)...)
}

// renderAppAutoPatchTitleProfile adds the reviewed labels to the ignore-all
// settings. An optional label is updated only where its app is installed and out
// of date, while a required one would also install it. The profile replaces the
// ignore-all one in place, so it has the same identifier, but its own UUID: a
// Mac's profile list then shows which of the two it holds.
// See https://appautopatch.app/reference/preferences/#optionallabels.
func renderAppAutoPatchTitleProfile(ignoreExternalDrives bool, settings AppAutoPatchSettings, labels []string, limits Limits) (Profile, error) {
	values := appAutoPatchValues(ignoreExternalDrives, settings, true, labels)
	identifier, _, payloadUUID := profileIdentity(appAutoPatchPreferences)
	profileUUID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.third-party-patcher.title-profile.v1\x00"+identifier)).String()
	return buildAs(identifier, profileUUID, payloadUUID, appAutoPatchPreferences, appAutoPatchPreferenceDomain, "App Auto-Patch preferences", values, limits, appAutoPatchApprovalPayloads(identifier)...)
}
