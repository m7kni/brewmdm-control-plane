// Package lifecycledeadline reports time-bound Homebrew lifecycle exposure
// from the inventory facts that the control plane currently persists.
package lifecycledeadline

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrForbidden   = errors.New("lifecycle deadline authority is unavailable")
	ErrUnavailable = errors.New("lifecycle deadline service is unavailable")
)

type classification string

const (
	affected   classification = "affected"
	unaffected classification = "unaffected"
	unknown    classification = "unknown"
)

// Report separates observed exposure from facts the current collection
// contract cannot establish. A missing classification is never treated as a
// clean result.
type Report struct {
	Deadlines   []Deadline  `json:"deadlines"`
	PrefixDrift PrefixDrift `json:"prefixDrift"`
}

type Deadline struct {
	ID               string    `json:"id"`
	Title            string    `json:"title"`
	DeadlineMonth    string    `json:"deadlineMonth"`
	Status           string    `json:"status"`
	Summary          string    `json:"summary"`
	AffectedDevices  []Device  `json:"affectedDevices"`
	UnknownDevices   []Device  `json:"unknownDevices"`
	AffectedPackages []Package `json:"affectedPackages"`
	UnknownPackages  []Package `json:"unknownPackages"`
	Truncated        bool      `json:"truncated"`
}

// Device and Package expose the identities the console needs for its existing
// detail routes; the service deliberately does not make presentation URLs an
// authority boundary.
type Device struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
}
type Package struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
}

// PrefixDrift classifies dual-prefix Homebrew topology from each device's one
// current facts head at the report's single database evaluation. "supported"
// names the classifier's capability, never a fleet-wide clean result: empty
// or truncated rows say nothing about devices that are not listed.
type PrefixDrift struct {
	Status          string              `json:"status"`
	Summary         string              `json:"summary"`
	EvaluatedAt     time.Time           `json:"evaluatedAt"`
	StaleCutoff     time.Time           `json:"staleCutoff"`
	PolicyRevision  int64               `json:"policyRevision"`
	AffectedDevices []PrefixDriftDevice `json:"affectedDevices"`
	UnknownDevices  []PrefixDriftDevice `json:"unknownDevices"`
	Truncated       bool                `json:"truncated"`
}

// PrefixDriftDevice carries the provenance of the head the row was classified
// from. Observation is nil only when the device has no facts head at all.
type PrefixDriftDevice struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Observation *PrefixDriftObservation `json:"observation"`
}

type PrefixDriftObservation struct {
	ObservationID string    `json:"observationId"`
	CollectedAt   time.Time `json:"collectedAt"`
	AcceptedAt    time.Time `json:"acceptedAt"`
	// Freshness is current, stale or future relative to EvaluatedAt.
	Freshness string `json:"freshness"`
	// HomebrewPrefixObservations is the head's validated v2 pair, omitted when
	// the head is v1, the producer omitted it, or the retained value is not a
	// valid pair. Omission is never absence.
	HomebrewPrefixObservations *PrefixObservations `json:"homebrewPrefixObservations,omitempty"`
}

type PrefixObservations struct {
	OptHomebrew string `json:"optHomebrew"`
	UsrLocal    string `json:"usrLocal"`
}

// evaluation is one database-time snapshot and its versioned freshness policy,
// shared by every classification in a report.
type evaluation struct {
	revision                 int64
	evaluatedAt, staleCutoff time.Time
}

type definition struct {
	ID, Title, DeadlineMonth, Summary string
}

func deadlineDefinitions() []definition {
	return []definition{
		{ID: "macos-x86_64-tier-3", Title: "macOS x86_64 moves to Tier 3", DeadlineMonth: "2026-09", Summary: "No CI or new bottles are expected after this published month."},
		{ID: "macos-x86_64-removal", Title: "macOS x86_64 support is removed", DeadlineMonth: "2027-09", Summary: "Intel support is expected to end after this published month."},
		{ID: "unsigned-cask-removal", Title: "Unsigned casks are due for removal", DeadlineMonth: "2026-09", Summary: "The current inventory does not record cask signing or deprecated-behaviour evidence."},
	}
}

func classifyArchitecture(value string) classification {
	switch value {
	case "x86_64":
		return affected
	case "arm64":
		return unaffected
	default:
		return unknown
	}
}

func packageIdentity(tap, token string) string {
	if tap == "" {
		return token
	}
	return tap + "/" + token
}

type Service struct {
	pool      *pgxpool.Pool
	pageItems uint64
}

func NewService(pool *pgxpool.Pool, pageItems uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems}
}

func (service *Service) Report(ctx context.Context, session auth.Session) (Report, error) {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return Report{}, ErrUnavailable
	}
	result := Report{Deadlines: make([]Deadline, 0, len(deadlineDefinitions()))}
	err := service.authorized(ctx, session, func(tx pgx.Tx) error {
		snapshot, err := evaluate(ctx, tx)
		if err != nil {
			return err
		}
		affectedDevices, unknownDevices, truncated, err := service.architectureDevicesAt(ctx, tx, snapshot)
		if err != nil {
			return err
		}
		result.PrefixDrift, err = service.prefixDrift(ctx, tx, snapshot)
		if err != nil {
			return err
		}
		for index, item := range deadlineDefinitions() {
			deadline := Deadline{
				ID: item.ID, Title: item.Title, DeadlineMonth: item.DeadlineMonth, Summary: item.Summary,
				AffectedDevices: []Device{}, UnknownDevices: []Device{}, AffectedPackages: []Package{}, UnknownPackages: []Package{},
			}
			if index < 2 {
				deadline.Status, deadline.AffectedDevices, deadline.UnknownDevices, deadline.Truncated = "supported", affectedDevices, unknownDevices, truncated
			} else {
				packages, packageTruncated, packageErr := service.unclassifiedCasks(ctx, tx)
				if packageErr != nil {
					return packageErr
				}
				deadline.Status, deadline.UnknownPackages, deadline.Truncated = "unknown", packages, packageTruncated
			}
			result.Deadlines = append(result.Deadlines, deadline)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return Report{}, ErrForbidden
		}
		return Report{}, ErrUnavailable
	}
	return result, nil
}

// evaluate freezes one database-time evaluation and its versioned policy for
// every classification in a report. Retained stale or future facts are not
// current evidence.
func evaluate(ctx context.Context, tx pgx.Tx) (evaluation, error) {
	var snapshot evaluation
	if err := tx.QueryRow(ctx, `SELECT revision, transaction_timestamp(), transaction_timestamp() - stale_after
		FROM endpoint_liveness_runtime_policy WHERE singleton`).Scan(&snapshot.revision, &snapshot.evaluatedAt, &snapshot.staleCutoff); err != nil {
		return evaluation{}, err
	}
	if snapshot.revision <= 0 || !snapshot.staleCutoff.Before(snapshot.evaluatedAt) {
		return evaluation{}, ErrUnavailable
	}
	return snapshot, nil
}

func (service *Service) architectureDevices(ctx context.Context, tx pgx.Tx) ([]Device, []Device, bool, error) {
	snapshot, err := evaluate(ctx, tx)
	if err != nil {
		return nil, nil, false, err
	}
	return service.architectureDevicesAt(ctx, tx, snapshot)
}

func (service *Service) architectureDevicesAt(ctx context.Context, tx pgx.Tx, snapshot evaluation) ([]Device, []Device, bool, error) {
	evaluatedAt, staleCutoff := snapshot.evaluatedAt, snapshot.staleCutoff
	affectedDevices, affectedTruncated, err := service.devicesForArchitecture(ctx, tx, "= 'x86_64'", evaluatedAt, staleCutoff)
	if err != nil {
		return nil, nil, false, err
	}
	unknownDevices, unknownTruncated, err := service.devicesForArchitecture(ctx, tx, "NOT IN ('arm64', 'x86_64')", evaluatedAt, staleCutoff)
	if err != nil {
		return nil, nil, false, err
	}
	return affectedDevices, unknownDevices, affectedTruncated || unknownTruncated, nil
}

func (service *Service) devicesForArchitecture(ctx context.Context, tx pgx.Tx, predicate string, evaluatedAt, staleCutoff time.Time) ([]Device, bool, error) {
	limit := int64(service.pageItems + 1) // #nosec G115 -- Report rejects pageItems at or above MaxInt64.
	rows, err := tx.Query(ctx, `WITH current_architecture AS (
		SELECT endpoint.id, endpoint.name,
		CASE WHEN observation.collected_at >= $3 AND observation.collected_at <= $2
			THEN COALESCE(observation.facts #>> '{hardware,architecture}', '')
			ELSE '' END AS architecture
		FROM managed_endpoints AS endpoint
		LEFT JOIN device_fact_heads AS head ON head.device_id = endpoint.id
		LEFT JOIN device_fact_observations AS observation ON observation.id = head.observation_id
		WHERE endpoint.status = 'active' AND endpoint.platform = 'macos'
		)
		SELECT id, name, architecture FROM current_architecture WHERE architecture `+predicate+`
		ORDER BY name ASC, id ASC LIMIT $1`, limit, evaluatedAt, staleCutoff)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := []Device{}
	truncated := false
	for rows.Next() {
		var item Device
		if err := rows.Scan(&item.ID, &item.Name, &item.Architecture); err != nil || !validDevice(item) {
			return nil, false, ErrUnavailable
		}
		if uint64(len(items)) >= service.pageItems {
			truncated = true
			continue
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return items, truncated, nil
}

// prefixClassification is evaluated in SQL over one head per Mac. The pair
// is used only for v2 or Mac v3/v4 and must be the closed pair object with two
// closed states; anything else yields no pair.
const prefixClassification = `WITH current_head AS (
	SELECT endpoint.id, endpoint.name, observation.id AS observation_id, observation.collected_at, observation.accepted_at,
	CASE WHEN observation.id IS NULL THEN NULL
		WHEN observation.collected_at < $3 THEN 'stale'
		WHEN observation.collected_at > $2 THEN 'future'
		ELSE 'current' END AS freshness,
	CASE WHEN (observation.facts ->> 'hashRevision' = 'brewmdm.device-facts/v2'
		OR (observation.facts ->> 'hashRevision' IN ('brewmdm.device-facts/v3', 'brewmdm.device-facts/v4') AND observation.facts ->> 'platform' = 'macos')) IS NOT TRUE THEN NULL
		-- A separate branch, because AND does not order evaluation and
		-- jsonb_object_keys raises on anything but an object.
		WHEN jsonb_typeof(observation.facts -> 'homebrewPrefixObservations') IS DISTINCT FROM 'object' THEN NULL
		WHEN (SELECT array_agg(member ORDER BY member) FROM jsonb_object_keys(observation.facts -> 'homebrewPrefixObservations') AS member) = ARRAY['optHomebrew', 'usrLocal']::text[]
		AND jsonb_typeof(observation.facts #> '{homebrewPrefixObservations,optHomebrew}') = 'string'
		AND jsonb_typeof(observation.facts #> '{homebrewPrefixObservations,usrLocal}') = 'string'
		AND observation.facts #>> '{homebrewPrefixObservations,optHomebrew}' IN ('present', 'absent', 'undetermined')
		AND observation.facts #>> '{homebrewPrefixObservations,usrLocal}' IN ('present', 'absent', 'undetermined')
		THEN observation.facts -> 'homebrewPrefixObservations' END AS pair
	FROM managed_endpoints AS endpoint
	LEFT JOIN device_fact_heads AS head ON head.device_id = endpoint.id
	LEFT JOIN device_fact_observations AS observation ON observation.id = head.observation_id
	WHERE endpoint.status = 'active' AND endpoint.platform = 'macos'
), classified AS (
	SELECT *, CASE
		WHEN freshness = 'current' AND pair ->> 'optHomebrew' = 'present' AND pair ->> 'usrLocal' = 'present' THEN 'affected'
		WHEN freshness = 'current' AND pair ->> 'optHomebrew' IN ('present', 'absent') AND pair ->> 'usrLocal' IN ('present', 'absent') THEN 'not-dual'
		ELSE 'unknown' END AS classification
	FROM current_head
)
SELECT id, name, observation_id, collected_at, accepted_at, freshness, pair ->> 'optHomebrew', pair ->> 'usrLocal'
FROM classified WHERE classification = $4
ORDER BY name ASC, id ASC LIMIT $1`

// maximumPolicyRevision keeps the revision exact for JSON number consumers.
const maximumPolicyRevision = 1<<53 - 1

func (service *Service) prefixDrift(ctx context.Context, tx pgx.Tx, snapshot evaluation) (PrefixDrift, error) {
	if snapshot.revision <= 0 || snapshot.revision > maximumPolicyRevision {
		return PrefixDrift{}, ErrUnavailable
	}
	affectedDevices, affectedTruncated, err := service.prefixDevices(ctx, tx, snapshot, "affected")
	if err != nil {
		return PrefixDrift{}, err
	}
	unknownDevices, unknownTruncated, err := service.prefixDevices(ctx, tx, snapshot, "unknown")
	if err != nil {
		return PrefixDrift{}, err
	}
	for _, item := range affectedDevices {
		// Revalidate the typed rows rather than trusting the SQL filter alone.
		if item.Observation == nil || item.Observation.Freshness != "current" || item.Observation.HomebrewPrefixObservations == nil ||
			*item.Observation.HomebrewPrefixObservations != (PrefixObservations{OptHomebrew: "present", UsrLocal: "present"}) {
			return PrefixDrift{}, ErrUnavailable
		}
	}
	return PrefixDrift{
		Status:          "supported",
		Summary:         "Affected devices currently report Homebrew installations in both /opt/homebrew and /usr/local. Devices without a current report that determines both prefixes are listed as unknown.",
		EvaluatedAt:     snapshot.evaluatedAt.UTC(),
		StaleCutoff:     snapshot.staleCutoff.UTC(),
		PolicyRevision:  snapshot.revision,
		AffectedDevices: affectedDevices,
		UnknownDevices:  unknownDevices,
		Truncated:       affectedTruncated || unknownTruncated,
	}, nil
}

func (service *Service) prefixDevices(ctx context.Context, tx pgx.Tx, snapshot evaluation, classification string) ([]PrefixDriftDevice, bool, error) {
	limit := int64(service.pageItems + 1) // #nosec G115 -- Report rejects pageItems at or above MaxInt64.
	rows, err := tx.Query(ctx, prefixClassification, limit, snapshot.evaluatedAt, snapshot.staleCutoff, classification)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := []PrefixDriftDevice{}
	truncated := false
	for rows.Next() {
		var item PrefixDriftDevice
		var observationID *uuid.UUID
		var collectedAt, acceptedAt *time.Time
		var freshness, optHomebrew, usrLocal *string
		if err := rows.Scan(&item.ID, &item.Name, &observationID, &collectedAt, &acceptedAt, &freshness, &optHomebrew, &usrLocal); err != nil {
			return nil, false, ErrUnavailable
		}
		if observationID != nil {
			if collectedAt == nil || acceptedAt == nil || freshness == nil || (optHomebrew == nil) != (usrLocal == nil) {
				return nil, false, ErrUnavailable
			}
			item.Observation = &PrefixDriftObservation{ObservationID: observationID.String(), CollectedAt: collectedAt.UTC(), AcceptedAt: acceptedAt.UTC(), Freshness: *freshness}
			if optHomebrew != nil {
				item.Observation.HomebrewPrefixObservations = &PrefixObservations{OptHomebrew: *optHomebrew, UsrLocal: *usrLocal}
			}
		}
		if !validPrefixDevice(item) {
			return nil, false, ErrUnavailable
		}
		if uint64(len(items)) >= service.pageItems {
			truncated = true
			continue
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return items, truncated, nil
}

func validPrefixDevice(value PrefixDriftDevice) bool {
	if _, err := canonicalid.Read(value.ID); err != nil || value.Name == "" || !validText(value.Name) {
		return false
	}
	if value.Observation == nil {
		return true
	}
	switch value.Observation.Freshness {
	case "current", "stale", "future":
	default:
		return false
	}
	pair := value.Observation.HomebrewPrefixObservations
	return pair == nil || (validPrefixState(pair.OptHomebrew) && validPrefixState(pair.UsrLocal))
}

func validPrefixState(value string) bool {
	return value == "present" || value == "absent" || value == "undetermined"
}

func (service *Service) unclassifiedCasks(ctx context.Context, tx pgx.Tx) ([]Package, bool, error) {
	limit := int64(service.pageItems + 1) // #nosec G115 -- Report rejects pageItems at or above MaxInt64.
	rows, err := tx.Query(ctx, `SELECT package.tap_key, package.token
		FROM device_homebrew_inventory_current_packages AS package
		JOIN managed_endpoints AS endpoint ON endpoint.id = package.device_id
		WHERE endpoint.status = 'active' AND endpoint.platform = 'macos' AND package.kind = 'cask'
		GROUP BY package.tap_key, package.token
		ORDER BY package.tap_key ASC, package.token ASC LIMIT $1`, limit)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := []Package{}
	truncated := false
	for rows.Next() {
		var tap, token string
		if err := rows.Scan(&tap, &token); err != nil || !validText(tap) || !validText(token) || token == "" {
			return nil, false, ErrUnavailable
		}
		if uint64(len(items)) >= service.pageItems {
			truncated = true
			continue
		}
		items = append(items, Package{Kind: "cask", Identity: packageIdentity(tap, token)})
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return items, truncated, nil
}

func (service *Service) authorized(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if operation == nil {
		return ErrForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrForbidden
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead)
		if err != nil {
			return ErrForbidden
		}
		return operation(tx)
	})
}

func validDevice(value Device) bool {
	return canonicalid.Valid(value.ID) && value.Name != "" && validText(value.Name) && validText(value.Architecture)
}
func validText(value string) bool { return !strings.ContainsRune(value, '\x00') }
