package ownerread

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleettrends"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// Dashboard is deliberately a collection of independently-authorized tiles.
// A missing tile means the caller cannot read its underlying projection; it is
// not a zero value and must never be rendered as one.
type Dashboard struct {
	OutdatedPackages     *DashboardOutdatedPackages `json:"outdatedPackages,omitempty"`
	AgentReleaseMismatch *DashboardCount            `json:"agentReleaseMismatch,omitempty"`
	Liveness             *DashboardLiveness         `json:"liveness,omitempty"`
	PolicyDeviation      *DashboardPolicyDeviation  `json:"policyDeviation,omitempty"`
	Operations           *DashboardOperations       `json:"operations,omitempty"`
	MDMPushExpiry        *DashboardMDMPushExpiry    `json:"mdmPushExpiry,omitempty"`
	MDMDeclarations      *DashboardMDMDeclarations  `json:"mdmDeclarations,omitempty"`
	DailyHistory         *fleettrends.History       `json:"dailyHistory,omitempty"`
}

type DashboardMDMPushExpiry struct {
	ExpiresAt  time.Time `json:"expiresAt"`
	ObservedAt time.Time `json:"observedAt"`
}

type DashboardMDMDeclarations struct {
	Invalid         int64                        `json:"invalid"`
	ObservedAt      *time.Time                   `json:"observedAt"`
	FirstIdentifier *string                      `json:"firstIdentifier"`
	FirstInvalid    *DashboardDeclarationPointer `json:"firstInvalid,omitempty"`
}

// DashboardDeclarationPointer addresses one observation on a readable device enrolment.
type DashboardDeclarationPointer struct {
	EnrolmentID string    `json:"enrolmentId"`
	ObservedAt  time.Time `json:"observedAt"`
	FocusKey    string    `json:"focusKey"`
}

type DashboardCount struct {
	Count      int64      `json:"count"`
	ObservedAt *time.Time `json:"observedAt"`
}
type DashboardPackage struct {
	Kind        string `json:"kind"`
	Identity    string `json:"identity"`
	DeviceCount int64  `json:"deviceCount"`
}
type DashboardOutdatedPackages struct {
	Count      int64              `json:"count"`
	ObservedAt *time.Time         `json:"observedAt"`
	Packages   []DashboardPackage `json:"packages"`
}

// DashboardManagementCounts partitions a count into mutually exclusive device populations.
type DashboardManagementCounts struct {
	AgentOnly   int64 `json:"agentOnly"`
	MDMOnly     int64 `json:"mdmOnly"`
	DualChannel int64 `json:"dualChannel"`
}

type DashboardLiveness struct {
	LinuxOnly           bool                       `json:"linuxOnly,omitempty"`
	Current             int64                      `json:"current"`
	Stale               int64                      `json:"stale"`
	NeverSeen           *int64                     `json:"neverSeen"`
	Retired             int64                      `json:"retired"`
	ObservedAt          *time.Time                 `json:"observedAt"`
	CurrentByManagement *DashboardManagementCounts `json:"currentByManagement,omitempty"`
	StaleByManagement   *DashboardManagementCounts `json:"staleByManagement,omitempty"`
}

// DashboardPolicyDeviation counts devices with at least one recorded policy failure.
type DashboardPolicyDeviation struct {
	DashboardCount
	ByManagement   *DashboardManagementCounts `json:"byManagement,omitempty"`
	StalePosture   int64                      `json:"stalePosture"`
	UnknownPosture int64                      `json:"unknownPosture"`
	Devices        []DashboardPolicyDevice    `json:"devices,omitempty"`
}

// DashboardPolicyDevice is a device admitted to the policy deviation count.
type DashboardPolicyDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Source     string    `json:"source"`
	Homebrew   bool      `json:"homebrew"`
	MDM        bool      `json:"mdm"`
	ObservedAt time.Time `json:"observedAt"`
}

type DashboardOperations struct {
	CompletedFailures *DashboardCount            `json:"completedFailures,omitempty"`
	Running           int64                      `json:"running"`
	Queued            int64                      `json:"queued"`
	RecentlyFailed    int64                      `json:"recentlyFailed"`
	ObservedAt        *time.Time                 `json:"observedAt"`
	LatestFailure     *DashboardOperationFailure `json:"latestFailure,omitempty"`
}

// DashboardOperationFailure identifies the latest failed-target observation.
// OperationID is nil when targets from different operations share that time.
type DashboardOperationFailure struct {
	OperationID *string   `json:"operationId"`
	ObservedAt  time.Time `json:"observedAt"`
}

// Dashboard reads only persisted source observations. observedAt is never the
// browser/render time: it is the newest source observation contributing to the
// corresponding tile. The release comparison is the same active release query
// used by update resolution, scoped to each endpoint's own ring and variant.
func (service *Service) Dashboard(ctx context.Context, session auth.Session) (Dashboard, error) {
	var result Dashboard
	err := service.withAuthorizedReadSnapshot(ctx, session, authz.FleetRead, true, func(tx pgx.Tx, capabilities readPermissions) error {
		if !capabilities.Has(authz.FleetRead) {
			return ErrForbidden
		}
		// Queue only authorised tiles. pgx sends them together on the same snapshot.
		var batch pgx.Batch
		{
			var tile DashboardOutdatedPackages
			var observed pgtype.Timestamptz
			batch.Queue(`SELECT count(*), max(as_of) FROM homebrew_inventory_package_rollups WHERE outdated_devices > 0`).QueryRow(func(row pgx.Row) error {
				if err := row.Scan(&tile.Count, &observed); err != nil {
					return fmt.Errorf("dashboard outdated packages: %w", err)
				}
				tile.ObservedAt = dashboardObservedAt(observed)
				return nil
			})
			batch.Queue(`SELECT kind, CASE WHEN tap_key = '' THEN token ELSE tap_key || '/' || token END, outdated_devices FROM homebrew_inventory_package_rollups WHERE outdated_devices > 0 ORDER BY outdated_devices DESC, kind, tap_key, token LIMIT $1`, service.queryLimit()).Query(func(rows pgx.Rows) error {
				for rows.Next() {
					var row DashboardPackage
					if err := rows.Scan(&row.Kind, &row.Identity, &row.DeviceCount); err != nil {
						return err
					}
					tile.Packages = append(tile.Packages, row)
				}
				if err := rows.Err(); err != nil {
					return err
				}
				if tile.Packages == nil {
					tile.Packages = []DashboardPackage{}
				}
				result.OutdatedPackages = &tile
				return nil
			})
		}
		if capabilities.Has(authz.EndpointUpdateRead) {
			var tile DashboardCount
			batch.Queue(`SELECT observation.agent_version, resolved.release_version, count(*), max(head.collected_at) FROM managed_endpoints AS endpoint JOIN device_homebrew_inventory_heads AS head ON head.device_id=endpoint.id JOIN homebrew_inventory_observations AS observation ON observation.device_id=head.device_id AND observation.observation_id=head.observation_id JOIN LATERAL (SELECT release.release_version FROM endpoint_update_releases AS release JOIN endpoint_update_rollout_rings AS rollout ON rollout.release_id=release.id AND rollout.ring=endpoint.update_ring WHERE rollout.state='active' AND release.endpoint_update_variant=endpoint.endpoint_update_variant ORDER BY release.created_at DESC, release.id DESC LIMIT 1) AS resolved ON true WHERE endpoint.status='active' AND endpoint.platform='macos' GROUP BY observation.agent_version, resolved.release_version`).Query(func(rows pgx.Rows) error {
				for rows.Next() {
					var agentVersion, releaseVersion string
					var count int64
					var observed pgtype.Timestamptz
					if err := rows.Scan(&agentVersion, &releaseVersion, &count, &observed); err != nil {
						return fmt.Errorf("dashboard agent version row: %w", err)
					}
					if !dashboardVersionPrecedes(agentVersion, releaseVersion) {
						continue
					}
					tile.Count += count
					if observedAt := dashboardObservedAt(observed); observedAt != nil && (tile.ObservedAt == nil || observedAt.After(*tile.ObservedAt)) {
						tile.ObservedAt = observedAt
					}
				}
				if err := rows.Err(); err != nil {
					return fmt.Errorf("dashboard agent version rows: %w", err)
				}
				result.AgentReleaseMismatch = &tile
				return nil
			})
		}
		queueDashboardLiveness(&batch, &result)
		if capabilities.Has(authz.PolicyRead) {
			queueDashboardPolicyDeviation(&batch, service.queryLimit()-1, &result)
		}
		if capabilities.Has(authz.OperationsRead) {
			var tile DashboardOperations
			var completed DashboardCount
			var completedBy time.Time
			var observed, failedAt pgtype.Timestamptz
			var operationID *string
			batch.Queue(`
WITH summary AS (
    SELECT count(*) FILTER (WHERE state='running') AS running,
           count(*) FILTER (WHERE state IN ('queued','offered','acknowledged')) AS queued,
           count(*) FILTER (WHERE state='failed') AS recently_failed,
           max(COALESCE(terminal_at, created_at)) AS observed_at,
           max(terminal_at) FILTER (WHERE state='failed') AS failed_at
    FROM operation_targets
    WHERE state IN ('running','queued','offered','acknowledged')
       OR (state='failed' AND terminal_at >= statement_timestamp() - interval '24 hours')
)
SELECT running, queued, recently_failed, observed_at, failed_at,
       CASE WHEN failed_at IS NOT NULL THEN (
           SELECT CASE WHEN min(operation_id::text) = max(operation_id::text) THEN min(operation_id::text) END
           FROM operation_targets WHERE state='failed' AND terminal_at=summary.failed_at
       ) END,
       (SELECT count(*) FROM (
           SELECT operation_id FROM operation_targets
           GROUP BY operation_id
           HAVING bool_or(state='failed')
              AND NOT bool_or(state IN ('queued','offered','acknowledged','running'))
              AND max(terminal_at) BETWEEN statement_timestamp()-interval '24 hours' AND statement_timestamp()
       ) AS completed), statement_timestamp()
FROM summary`).QueryRow(func(row pgx.Row) error {
				if err := row.Scan(&tile.Running, &tile.Queued, &tile.RecentlyFailed, &observed, &failedAt, &operationID, &completed.Count, &completedBy); err != nil {
					return fmt.Errorf("dashboard operations: %w", err)
				}
				// Only a drill-through needs a fixed end of the window. An empty
				// dashboard must not acquire a new timestamp on every poll.
				if completed.Count > 0 {
					completedBy = completedBy.UTC()
					completed.ObservedAt = &completedBy
					tile.CompletedFailures = &completed
				}
				tile.ObservedAt = dashboardObservedAt(observed)
				if failureTime := dashboardObservedAt(failedAt); failureTime != nil {
					tile.LatestFailure = &DashboardOperationFailure{OperationID: operationID, ObservedAt: *failureTime}
				}
				result.Operations = &tile
				return nil
			})
		}
		// The stored certificate expiry is metadata from a completed push-certificate
		// import. No credential coordinate or certificate material leaves this read.
		var expiry, updated pgtype.Timestamptz
		batch.Queue(`SELECT expires_at, updated_at FROM mdm_instance_credentials WHERE credential_kind='push-certificate'`).QueryRow(func(row pgx.Row) error {
			if err := row.Scan(&expiry, &updated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("dashboard MDM push expiry: %w", err)
			}
			if expiry.Valid && updated.Valid {
				result.MDMPushExpiry = &DashboardMDMPushExpiry{ExpiresAt: expiry.Time.UTC(), ObservedAt: updated.Time.UTC()}
			}
			return nil
		})
		// A failure is counted only when an ingested device status report explicitly
		// marks a declaration invalid. Missing or malformed categories stay unknown,
		// and so does a report from an earlier authentication generation.
		var mdm DashboardMDMDeclarations
		var factObservation pgtype.Timestamptz
		batch.Queue(`
SELECT count(*) FILTER (WHERE declaration.item->>'valid'='invalid' AND COALESCE(declaration.item->>'identifier','')<>''),
       COALESCE(
           max(facts.observed_at) FILTER (WHERE declaration.item->>'valid'='invalid' AND COALESCE(declaration.item->>'identifier','')<>''),
           max(facts.observed_at)
       )
FROM mdm_declaration_status_facts AS facts
LEFT JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(facts.value->'activations') = 'array' THEN facts.value->'activations' ELSE '[]'::jsonb END ||
    CASE WHEN jsonb_typeof(facts.value->'configurations') = 'array' THEN facts.value->'configurations' ELSE '[]'::jsonb END ||
    CASE WHEN jsonb_typeof(facts.value->'assets') = 'array' THEN facts.value->'assets' ELSE '[]'::jsonb END ||
    CASE WHEN jsonb_typeof(facts.value->'management') = 'array' THEN facts.value->'management' ELSE '[]'::jsonb END
) WITH ORDINALITY AS declaration(item, ordinal) ON true
WHERE facts.path='management.declarations'
  AND ` + statusfacts.UsableStatusFactPredicate("facts") + `
  AND (
      jsonb_typeof(facts.value->'activations') = 'array'
      OR jsonb_typeof(facts.value->'configurations') = 'array'
      OR jsonb_typeof(facts.value->'assets') = 'array'
      OR jsonb_typeof(facts.value->'management') = 'array'
  )`).QueryRow(func(row pgx.Row) error {
			if err := row.Scan(&mdm.Invalid, &factObservation); err != nil {
				return fmt.Errorf("dashboard MDM declarations: %w", err)
			}
			mdm.ObservedAt = dashboardObservedAt(factObservation)
			return nil
		})
		if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
			return fmt.Errorf("read dashboard tiles: %w", err)
		}
		if mdm.ObservedAt != nil {
			identifier, enrolmentID, evidence, err := statusfacts.InvalidDeclarationRepresentative(ctx, tx, nil)
			if err != nil {
				return fmt.Errorf("dashboard MDM declaration identifier: %w", err)
			}
			if identifier != "" {
				mdm.FirstIdentifier = &identifier
			}
			if evidence != nil {
				eligible, err := posture.IsDeviceEnrolment(ctx, tx, enrolmentID)
				if err != nil {
					return fmt.Errorf("dashboard MDM declaration enrolment: %w", err)
				}
				if eligible {
					mdm.FirstInvalid = &DashboardDeclarationPointer{EnrolmentID: enrolmentID.String(), ObservedAt: evidence.ObservedAt, FocusKey: evidence.FocusKey}
				}
			}
			result.MDMDeclarations = &mdm
		}
		metrics := []string{"liveness"}
		if capabilities.Has(authz.VulnerabilitiesRead) {
			metrics = append(metrics, "vulnerabilities")
		}
		result.DailyHistory = fleettrends.ReadOptional(ctx, tx, metrics...)
		return nil
	})
	if err != nil {
		return Dashboard{}, classify(err)
	}
	return result, nil
}

func dashboardObservedAt(value pgtype.Timestamptz) *time.Time {
	if !value.Valid || value.Time.IsZero() {
		return nil
	}
	result := value.Time.UTC()
	return &result
}

// dashboardVersionPrecedes ports the endpoint update verifier's version
// precedence exactly. Build metadata does not affect precedence, prereleases
// sort below a release, numeric prerelease identifiers sort before text, and
// malformed versions do not support an "older" claim.
func dashboardVersionPrecedes(candidate, release string) bool {
	parsedCandidate, ok := parseDashboardVersion(candidate)
	if !ok {
		return false
	}
	parsedRelease, ok := parseDashboardVersion(release)
	if !ok {
		return false
	}
	return compareDashboardVersions(parsedCandidate, parsedRelease) < 0
}

type dashboardVersion struct {
	core       []uint64
	prerelease []dashboardVersionIdentifier
}

type dashboardVersionIdentifier struct {
	numeric *uint64
	text    string
}

func parseDashboardVersion(value string) (dashboardVersion, bool) {
	buildParts := strings.SplitN(value, "+", 2)
	if buildParts[0] == "" || len(buildParts) == 2 && buildParts[1] == "" {
		return dashboardVersion{}, false
	}
	releaseParts := strings.SplitN(buildParts[0], "-", 2)
	components := strings.Split(releaseParts[0], ".")
	if len(components) == 0 {
		return dashboardVersion{}, false
	}
	result := dashboardVersion{core: make([]uint64, 0, len(components))}
	for _, component := range components {
		if component == "" || !dashboardDigits(component) {
			return dashboardVersion{}, false
		}
		numeric, err := strconv.ParseUint(component, 10, 64)
		if err != nil {
			return dashboardVersion{}, false
		}
		result.core = append(result.core, numeric)
	}
	if len(releaseParts) == 1 {
		return result, true
	}
	identifiers := strings.Split(releaseParts[1], ".")
	if len(identifiers) == 0 {
		return dashboardVersion{}, false
	}
	result.prerelease = make([]dashboardVersionIdentifier, 0, len(identifiers))
	for _, identifier := range identifiers {
		if identifier == "" || !dashboardPrereleaseIdentifier(identifier) {
			return dashboardVersion{}, false
		}
		if dashboardDigits(identifier) {
			if numeric, err := strconv.ParseUint(identifier, 10, 64); err == nil {
				result.prerelease = append(result.prerelease, dashboardVersionIdentifier{numeric: &numeric})
				continue
			}
		}
		result.prerelease = append(result.prerelease, dashboardVersionIdentifier{text: identifier})
	}
	return result, true
}

func compareDashboardVersions(lhs, rhs dashboardVersion) int {
	sharedCore := min(len(lhs.core), len(rhs.core))
	for index := 0; index < sharedCore; index++ {
		if lhs.core[index] < rhs.core[index] {
			return -1
		}
		if lhs.core[index] > rhs.core[index] {
			return 1
		}
	}
	if len(lhs.core) != len(rhs.core) {
		remainder := lhs.core[sharedCore:]
		if len(lhs.core) < len(rhs.core) {
			remainder = rhs.core[sharedCore:]
		}
		for _, component := range remainder {
			if component != 0 {
				if len(lhs.core) < len(rhs.core) {
					return -1
				}
				return 1
			}
		}
	}
	if lhs.prerelease == nil && rhs.prerelease == nil {
		return 0
	}
	if lhs.prerelease == nil {
		return 1
	}
	if rhs.prerelease == nil {
		return -1
	}
	sharedPrerelease := min(len(lhs.prerelease), len(rhs.prerelease))
	for index := 0; index < sharedPrerelease; index++ {
		if comparison := compareDashboardVersionIdentifiers(lhs.prerelease[index], rhs.prerelease[index]); comparison != 0 {
			return comparison
		}
	}
	if len(lhs.prerelease) < len(rhs.prerelease) {
		return -1
	}
	if len(lhs.prerelease) > len(rhs.prerelease) {
		return 1
	}
	return 0
}

func compareDashboardVersionIdentifiers(lhs, rhs dashboardVersionIdentifier) int {
	if lhs.numeric != nil && rhs.numeric != nil {
		if *lhs.numeric < *rhs.numeric {
			return -1
		}
		if *lhs.numeric > *rhs.numeric {
			return 1
		}
		return 0
	}
	if lhs.numeric != nil {
		return -1
	}
	if rhs.numeric != nil {
		return 1
	}
	if lhs.text < rhs.text {
		return -1
	}
	if lhs.text > rhs.text {
		return 1
	}
	return 0
}

func dashboardDigits(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func dashboardPrereleaseIdentifier(value string) bool {
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character < 'a' || character > 'z' {
			if character < 'A' || character > 'Z' {
				if character < '0' || character > '9' {
					if character != '-' {
						return false
					}
				}
			}
		}
	}
	return true
}
