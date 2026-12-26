package report

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

var errReportTitleNotFound = errors.New("report title not found")

func validTitleID(value string) bool {
	return canonicalid.Valid(value)
}

// titlePatch is a current snapshot, not a reconstruction of the requested
// history window. The admission clock starts at local admission. The upstream
// observation clock records when BrewMDM first saw the current version in the
// reviewed release source, not when the publisher released it.
func titlePatch(ctx context.Context, tx pgx.Tx, titleID string, now time.Time, scope reportScope) (rowSource, error) {
	var titles []pkgcatalogue.TitlePatchEvidence
	var err error
	if scope.restricted {
		titles, err = pkgcatalogue.ReadTitlePatchEvidenceForScope(ctx, tx, titleID, now, scope.userID, scope.qualified)
	} else {
		titles, err = pkgcatalogue.ReadTitlePatchEvidence(ctx, tx, titleID, now)
	}
	if err != nil {
		return nil, err
	}
	if scope.restricted {
		filtered := make([]pkgcatalogue.TitlePatchEvidence, 0, len(titles))
		for _, title := range titles {
			if len(title.Targets) > 0 {
				filtered = append(filtered, title)
			}
		}
		titles = filtered
	}
	if titleID != "" && len(titles) == 0 {
		return nil, errReportTitleNotFound
	}
	limits, err := observation.LimitsV1()
	if err != nil {
		return nil, err
	}
	source := func(emit func(Row) error) error {
		for _, title := range titles {
			summary := row("title", "titleId", title.ID, "title", title.Name, "bundleId", title.Bundle,
				"latestAdmittedVersion", patchVersion(title.LatestAdmittedVersion), "firstAdmittedAt", optionalTime(title.FirstAdmittedAt),
				"upstreamVersion", patchVersion(title.UpstreamVersion), "upstreamFirstObservedAt", optionalTime(title.UpstreamFirstObservedAt),
				"upstreamPublishedAt", nil)
			details := make([]Row, 0, len(title.Targets))
			var counts titlePatchCounts
			for _, target := range title.Targets {
				detail := titlePatchTargetRow(title, target, now, limits)
				details = append(details, detail)
				counts.add(detail)
			}
			counts.write(summary)
			if err := emit(summary); err != nil {
				return err
			}
			if err := sliceRows(details)(emit); err != nil {
				return err
			}
		}
		return nil
	}
	if titleID != "" {
		return source, nil
	}
	return joinRows(source, brewPackagePatchScoped(ctx, tx, scope), iosManagedAppPatch(ctx, tx, scope)), nil
}

// iosManagedAppCTE selects one row per MDM-managed app on each active iPhone or
// iPad device channel, from the last acknowledged InstalledApplicationList
// envelope (the same ownership join the device read uses). Apple marks an app
// installed by a management source with the Source key; apps without it are
// the user's own and stay out of the report. HasUpdateAvailable is Apple's
// own verdict and is only sent for some apps, so an absent key is unknown,
// never up to date.
const iosManagedAppCTE = `WITH managed AS (
SELECT e.id AS enrolment_id, f.observed_at, item.value AS item
FROM mdm_inventory_facts f
JOIN mdm_enrolments e ON e.id=f.enrolment_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='ios'
JOIN mdm_commands c ON c.id=f.command_id AND c.request_type=f.request_type
JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=c.id AND q.state='acknowledged'
JOIN mdm_command_results r ON r.enrolment_id=q.enrolment_id AND r.command_id=c.id AND r.queue_id=q.id AND r.status='Acknowledged'
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.value->'items')='array' THEN f.value->'items' ELSE '[]'::jsonb END) AS item(value)
WHERE f.request_type='InstalledApplicationList' AND f.path=$1 AND f.value->>'state'='reported'
AND COALESCE(item.value->>'Source','')<>'' AND COALESCE(item.value->>'Identifier','')<>''
), versioned AS (
SELECT enrolment_id, observed_at, item->>'Identifier' AS identifier, COALESCE(item->>'Name','') AS name,
 COALESCE(NULLIF(item->>'ShortVersion',''), NULLIF(item->>'Version',''), '') AS version,
 CASE item->>'HasUpdateAvailable' WHEN 'true' THEN 'outdated' WHEN 'false' THEN 'up-to-date' ELSE 'unknown' END AS update_state
FROM managed
)`

func iosManagedAppQuery(scope reportScope) (string, []any) {
	if !scope.restricted {
		return iosManagedAppCTE, []any{inventory.InstalledApplicationsPath}
	}
	cte := `WITH access_scope AS MATERIALIZED (
SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
), managed AS (
SELECT e.id AS enrolment_id, f.observed_at, item.value AS item
FROM mdm_inventory_facts f
JOIN mdm_enrolments e ON e.id=f.enrolment_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='ios'
JOIN mdm_commands c ON c.id=f.command_id AND c.request_type=f.request_type
JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=c.id AND q.state='acknowledged'
JOIN mdm_command_results r ON r.enrolment_id=q.enrolment_id AND r.command_id=c.id AND r.queue_id=q.id AND r.status='Acknowledged'
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.value->'items')='array' THEN f.value->'items' ELSE '[]'::jsonb END) AS item(value)
WHERE f.request_type='InstalledApplicationList' AND f.path=$1 AND f.value->>'state'='reported'
AND COALESCE(item.value->>'Source','')<>'' AND COALESCE(item.value->>'Identifier','')<>''` + scope.enrolmentFilter("e.id", "e.device_channel_id") + `
), versioned AS (
SELECT enrolment_id, observed_at, item->>'Identifier' AS identifier, COALESCE(item->>'Name','') AS name,
 COALESCE(NULLIF(item->>'ShortVersion',''), NULLIF(item->>'Version',''), '') AS version,
 CASE item->>'HasUpdateAvailable' WHEN 'true' THEN 'outdated' WHEN 'false' THEN 'up-to-date' ELSE 'unknown' END AS update_state
FROM managed
)`
	return cte, []any{inventory.InstalledApplicationsPath, scope.userID, scope.qualified}
}

// iosManagedAppPatch lists each managed iPhone and iPad app with device counts,
// then one row per device so the console can open the device record.
func iosManagedAppPatch(ctx context.Context, tx pgx.Tx, scope reportScope) rowSource {
	cte, args := iosManagedAppQuery(scope)
	return joinRows(queryRows(func() (pgx.Rows, error) {
		return tx.Query(ctx, cte+`
SELECT identifier, min(name), count(*)::bigint,
 count(*) FILTER (WHERE update_state='up-to-date')::bigint,
 count(*) FILTER (WHERE update_state='outdated')::bigint,
 COALESCE(array_agg(DISTINCT version) FILTER (WHERE version<>''), '{}')
FROM versioned GROUP BY identifier ORDER BY identifier COLLATE "C"`, args...)
	}, func(result pgx.Rows) (Row, error) {
		var identifier, name string
		var installed, current, outdated int64
		var versions []string
		if err := result.Scan(&identifier, &name, &installed, &current, &outdated, &versions); err != nil {
			return nil, err
		}
		return iosAppRow(identifier, name, installed, current, outdated, versions), nil
	}), queryRows(func() (pgx.Rows, error) {
		return tx.Query(ctx, cte+`
SELECT identifier, name, enrolment_id::text, version, update_state, observed_at
FROM versioned ORDER BY identifier COLLATE "C", enrolment_id`, args...)
	}, func(result pgx.Rows) (Row, error) {
		var identifier, name, enrolment, version, state string
		var observed time.Time
		if err := result.Scan(&identifier, &name, &enrolment, &version, &state, &observed); err != nil {
			return nil, err
		}
		return iosAppDeviceRow(identifier, name, enrolment, version, state, observed), nil
	}))
}

func iosAppRow(identifier, name string, installed, current, outdated int64, versions []string) Row {
	return row("ios-app", "bundleId", identifier, "app", name,
		"devicesInstalled", installed, "upToDateDevices", current, "outdatedDevices", outdated,
		"updateUnknownDevices", installed-current-outdated, "installedVersions", strings.Join(versions, "; "))
}

func iosAppDeviceRow(identifier, name, enrolment, version, state string, observed time.Time) Row {
	return row("ios-app-device", "bundleId", identifier, "app", name, "enrolmentId", enrolment,
		"installedVersion", optionalString(version), "updateState", state, "observedAt", optionalTime(&observed))
}

// brewPackagePatch summarises installed Homebrew formulae and casks across active
// Macs. Latest known version is what the device-side outdated check reported,
// not a vendor lookup; a package whose devices disagree is given none. The
// package detail page holds the per-device drill-down.
func brewPackagePatch(ctx context.Context, tx pgx.Tx) rowSource {
	return brewPackagePatchScoped(ctx, tx, reportScope{})
}

func brewPackagePatchScoped(ctx context.Context, tx pgx.Tx, scope reportScope) rowSource {
	return queryRows(func() (pgx.Rows, error) {
		prefix := "WITH "
		filter := ""
		var args []any
		if scope.restricted {
			prefix = `WITH access_scope AS MATERIALIZED (
    SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
), `
			filter = scope.endpointFilter("endpoint.id")
			args = []any{scope.userID, scope.qualified}
		}
		return tx.Query(ctx, prefix+`versions AS (
    SELECT package.kind, package.tap_key, package.token,
           COALESCE(package.facts->>'linkedVersion', package.facts->>'installedVersion', '') AS installed,
           package.facts->>'currentVersion' AS latest,
           count(*) AS devices,
           count(*) FILTER (WHERE package.facts->>'outdated' = 'true') AS outdated
    FROM device_homebrew_inventory_current_packages package
    JOIN managed_endpoints endpoint ON endpoint.id = package.device_id
    WHERE endpoint.status = 'active'`+filter+`
    GROUP BY 1, 2, 3, 4, 5
)
SELECT kind, tap_key, token, sum(devices)::bigint, sum(outdated)::bigint,
       COALESCE(array_agg(DISTINCT installed ORDER BY installed) FILTER (WHERE installed <> ''), '{}'),
       COALESCE(array_agg(DISTINCT latest ORDER BY latest) FILTER (WHERE latest <> ''), '{}')
FROM versions
GROUP BY kind, tap_key, token
ORDER BY kind COLLATE "C", token COLLATE "C", tap_key COLLATE "C"`, args...)
	}, func(result pgx.Rows) (Row, error) {
		var kind, tap, token string
		var installed, outdated int64
		var versions, latest []string
		if err := result.Scan(&kind, &tap, &token, &installed, &outdated, &versions, &latest); err != nil {
			return nil, err
		}
		return brewPackageRow(kind, tap+"/"+token, installed, outdated, versions, latest), nil
	})
}

func brewPackageRow(kind, identity string, installed, outdated int64, versions, latest []string) Row {
	var latestKnown any
	if len(latest) == 1 {
		latestKnown = latest[0]
	}
	return row("brew-package", "packageKind", kind, "package", identity,
		"devicesInstalled", installed, "upToDateDevices", installed-outdated, "outdatedDevices", outdated,
		"installedVersions", strings.Join(versions, "; "), "latestKnownVersion", latestKnown)
}

// The desired positions partition the eligible cohort. The other counts
// describe independent facts about those same Macs, not extra targets.
type titlePatchCounts struct {
	assigned, eligible, pinned, matches, older, newer, missing, incomparable, unknown int
	behind, unknownInventory, pending                                                 int
}

func (counts *titlePatchCounts) add(detail Row) {
	if detail["patcherClaimState"] == "withdrawn" {
		return
	}
	counts.assigned++
	if detail["desiredPosition"] == "not-applicable" {
		return
	}
	counts.eligible++
	switch detail["desiredPosition"] {
	case "matches":
		counts.matches++
		if detail["assignmentPolicy"] != pkgcatalogue.PolicyFollowApproved && detail["patcherClaimState"] == nil {
			counts.pinned++
		}
	case "older":
		counts.older++
	case "newer":
		counts.newer++
	case "required-missing":
		counts.missing++
	case "incomparable":
		counts.incomparable++
	case "unknown":
		counts.unknown++
	}
	if detail["cataloguePosition"] == "older" {
		counts.behind++
	}
	if detail["inventoryState"] == "stale" || detail["inventoryState"] == "unknown" {
		counts.unknownInventory++
	}
	if detail["deliveryPending"] == true {
		counts.pending++
	}
}

func (counts titlePatchCounts) write(summary Row) {
	summary["assignedTargets"] = counts.assigned
	summary["eligibleMacs"] = counts.eligible
	summary["pinnedMatches"] = counts.pinned
	summary["desiredMatches"] = counts.matches
	summary["olderThanDesired"] = counts.older
	summary["newerThanDesired"] = counts.newer
	summary["requiredMissing"] = counts.missing
	summary["incomparableToDesired"] = counts.incomparable
	summary["unknownDesiredPosition"] = counts.unknown
	summary["olderThanCatalogue"] = counts.behind
	summary["unknownInventory"] = counts.unknownInventory
	summary["pendingDeliveries"] = counts.pending
}

func titlePatchTargetRow(title pkgcatalogue.TitlePatchEvidence, target pkgcatalogue.TitlePatchTarget, now time.Time, limits observation.Limits) Row {
	var desiredID, desiredNumber, desiredVersion, confirmed, daysBehind any
	var desiredReference *string
	if target.Desired != nil {
		desiredID, desiredNumber, desiredVersion = target.Desired.RevisionID, target.Desired.RevisionNumber, target.Desired.TargetVersion
		desiredReference = &target.Desired.TargetVersion
	}
	if p := target.Patcher; p != nil && p.ClaimState == "active" && target.IneligibleReason == "" {
		desiredReference, desiredVersion = p.TargetVersion, patchVersion(p.TargetVersion)
	}
	desiredPosition := titlePatchDesiredPosition(target, desiredReference, limits)
	cataloguePosition := titlePatchPosition(target, title.LatestAdmittedVersion, limits)
	publisherChanged := target.Patcher != nil && target.Patcher.ClaimState == "active" && target.Patcher.PublisherChange != nil
	if publisherChanged {
		desiredPosition, cataloguePosition = otherPublisherPosition(desiredPosition), otherPublisherPosition(cataloguePosition)
	}
	if cataloguePosition == "older" && title.FirstAdmittedAt != nil && !title.FirstAdmittedAt.After(now) {
		daysBehind = int64(now.Sub(*title.FirstAdmittedAt) / (24 * time.Hour))
	}
	// Inventory from before App Auto-Patch could update the title shows today's
	// version position while fresh, but cannot confirm an update. Later
	// inventory confirms the version only, not what installed it.
	if p := target.Patcher; desiredPosition == "matches" && target.ObservedAt != nil &&
		(p == nil || (p.AppliedAt != nil && target.ObservedAt.After(*p.AppliedAt))) {
		confirmed = optionalTime(target.ObservedAt)
	}
	var attemptRevision, commandState, queuedAt, lastDispatchedAt, ackState, ackAt any
	deliveryPending := false
	if a := target.Attempt; a != nil {
		attemptRevision = a.RevisionID
		deliveryPending = target.IneligibleReason == "" && target.Desired != nil &&
			a.RevisionID == target.Desired.RevisionID && a.Outcome == "in-progress"
		commandState, queuedAt = a.Delivery.Queued.Command, optionalTime(&a.QueuedAt)
		if dispatch := a.Delivery.Queued.LastDispatchedAt; dispatch != nil && !dispatch.After(now) {
			lastDispatchedAt = optionalTime(dispatch)
		}
		ackState, ackAt = a.Delivery.Acknowledgement.State, optionalTime(a.Delivery.Acknowledgement.At)
	}
	var source any
	if target.ObservedAt != nil {
		source = "authenticated-installed-application-list"
	}
	detail := row("assigned-mac", "titleId", title.ID, "title", title.Name, "enrolmentId", target.EnrolmentID,
		"assignmentPolicy", target.AssignmentPolicy, "assignmentState", target.AssignmentState, "ineligibleReason", optionalString(target.IneligibleReason),
		"desiredRevisionId", desiredID, "desiredRevisionNumber", desiredNumber, "desiredVersion", desiredVersion, "desiredPosition", desiredPosition,
		"inventoryState", target.InventoryState, "installedVersion", patchVersion(target.InstalledVersion), "observedAt", optionalTime(target.ObservedAt), "observationSource", source,
		"cataloguePosition", cataloguePosition, "daysBehindCatalogue", daysBehind, "confirmedInstalledAt", confirmed,
		"attemptRevisionId", attemptRevision, "commandState", commandState, "queuedAt", queuedAt, "acknowledgementState", ackState, "acknowledgedAt", ackAt,
		"deliveryPending", deliveryPending, "policyDeadlineState", "unknown", "lastDispatchedAt", lastDispatchedAt)
	if p := target.Patcher; p != nil {
		detail["patcherClaimState"], detail["patcherRelease"], detail["patcherInstallMode"] = p.ClaimState, p.Release, p.InstallMode
		detail["patcherProgress"], detail["patcherObservedAt"] = "unknown", nil
		if p.ClaimState == "active" && p.ObservedAt != nil {
			detail["patcherProgress"], detail["patcherObservedAt"] = p.Progress, optionalTime(p.ObservedAt)
		}
		detail["patcherDetail"] = nil
		if publisherChanged {
			detail["patcherProgress"], detail["patcherObservedAt"] = "publisher-changed", optionalTime(&p.PublisherChange.SampledAt)
			detail["patcherDetail"] = p.PublisherChange.Explanation()
		}
		var message, failedAt any
		if f := p.Failure; f != nil {
			failedAt = optionalTime(&f.At)
			message = f.Reason
			if f.Domain != nil && f.Code != nil {
				message = *f.Domain + " " + *f.Code
			}
		}
		detail["patcherFailureReason"], detail["patcherFailureDetail"], detail["patcherFailedAt"] = optionalString(p.FailureReason), message, failedAt
	}
	return detail
}

// otherPublisherPosition keeps another publisher's app from counting as current:
// its version number says nothing about the approved app's.
func otherPublisherPosition(position string) string {
	if position == "matches" || position == "newer" {
		return "incomparable"
	}
	return position
}

func titlePatchDesiredPosition(target pkgcatalogue.TitlePatchTarget, reference *string, limits observation.Limits) string {
	if p := target.Patcher; p != nil && p.ClaimState == "active" && p.InstallMode == "require" && target.IneligibleReason == "" && target.InventoryState == "absent" {
		return "required-missing"
	}
	return titlePatchPosition(target, reference, limits)
}

func titlePatchPosition(target pkgcatalogue.TitlePatchTarget, reference *string, limits observation.Limits) string {
	if target.IneligibleReason != "" {
		return "not-applicable"
	}
	if p := target.Patcher; p != nil && (p.ClaimState != "active" || (p.InstallMode == "update" && target.InventoryState == "absent")) {
		return "not-applicable"
	}
	if reference == nil {
		return "unknown"
	}
	switch target.InventoryState {
	case "absent":
		return "required-missing"
	case "incomparable":
		return "incomparable"
	case "reported":
		if target.InstalledVersion == nil {
			return "unknown"
		}
		switch observation.CompareAssignmentVersions(*target.InstalledVersion, *reference, limits) {
		case -1:
			return "older"
		case 0:
			return "matches"
		case 1:
			return "newer"
		default:
			return "incomparable"
		}
	default:
		return "unknown"
	}
}

func patchVersion(version *string) any {
	if version == nil {
		return nil
	}
	return *version
}
