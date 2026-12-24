package observation

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"time"
)

//go:embed package-catalogue-limits.v1.json
var limitsJSON []byte

// Limits are the catalogue's numeric bounds. package-catalogue-limits.v1.json
// is their only source.
type Limits struct {
	// PackageBytes bounds one uploaded package.
	PackageBytes int64
	// ZIPBytes and ZIPDirectoryBytes bound one outer ZIP and the bytes read
	// while indexing its directory, before any member is opened.
	ZIPBytes, ZIPDirectoryBytes int64
	// AssignmentAttempts bounds the delivery attempts reconciliation queues for
	// one item, enrolment and revision.
	AssignmentAttempts int
	// UpdateTimingDays bounds each operator-entered duration in elapsed days.
	UpdateTimingDays int
	// InventoryFreshness is how old an installed-application observation may
	// be and still decide an install or update.
	InventoryFreshness time.Duration
	// ReconcileEnrolments bounds the enrolments one reconcile or status read
	// evaluates; the rest continue from the returned cursor.
	ReconcileEnrolments int
	// VersionComponents and VersionComponentDigits bound the dotted integer
	// versions reconciliation compares; a longer version is incomparable.
	VersionComponents      int
	VersionComponentDigits int
	// ObservedVersionBytes bounds a version an inventory answer reports; a
	// longer one is not an observation. It matches the revision's
	// target_version column bound.
	ObservedVersionBytes int
	// LiveAssignmentsPerItem bounds an item's live assignments.
	LiveAssignmentsPerItem int
	// SelfServiceDeviceSubmissions bounds the self-service submissions recorded
	// from one Mac, whichever local users made them, in any
	// SelfServiceDeviceWindow.
	SelfServiceDeviceSubmissions int
	SelfServiceDeviceWindow      time.Duration
	// HostedURLLifetime is how long one signed URL to a hosted package or its
	// manifest can be used: 30 minutes, the ratified bound, and never more.
	HostedURLLifetime time.Duration
	// Sweep budgets are service-local work limits, not policy settings.
	SweepCadence, SweepTickBudget, SweepTargetBudget, SweepLockBudget time.Duration
	SweepHistoryRows, SweepInventoryBytes                             int
	SweepInventoryRetry                                               time.Duration
}

// LimitsV1 reads the embedded limits file strictly.
func LimitsV1() (Limits, error) { return parseLimits(limitsJSON) }

func parseLimits(raw []byte) (Limits, error) {
	invalid := errors.New("invalid package catalogue limits")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return Limits{}, invalid
	}
	var out Limits
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return Limits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return Limits{}, invalid
		}
		switch key {
		case "formatVersion":
			if number != 1 {
				return Limits{}, invalid
			}
		case "packageBytes":
			if number == 0 || number > 1<<40 {
				return Limits{}, invalid
			}
			out.PackageBytes = int64(number) // #nosec G115 -- bounded above.
		case "zipBytes":
			// Vendor archives of large apps are a few hundred MiB; the outer
			// ZIP is quarantined, never published, and must stay below the package bound.
			if number == 0 || number > 1<<30 {
				return Limits{}, invalid
			}
			out.ZIPBytes = int64(number) // #nosec G115 -- bounded above.
		case "zipDirectoryBytes":
			if number == 0 || number > 64<<20 {
				return Limits{}, invalid
			}
			out.ZIPDirectoryBytes = int64(number) // #nosec G115 -- bounded above.
		case "assignmentAttempts":
			if number == 0 || number > 100 {
				return Limits{}, invalid
			}
			out.AssignmentAttempts = int(number) // #nosec G115 -- bounded above.
		case "updateTimingDays":
			if number == 0 || number > 365 {
				return Limits{}, invalid
			}
			out.UpdateTimingDays = int(number) // #nosec G115 -- bounded above.
		case "inventoryFreshnessSeconds":
			if number < 60 || number > 30*24*60*60 {
				return Limits{}, invalid
			}
			out.InventoryFreshness = time.Duration(number) * time.Second // #nosec G115 -- bounded above.
		case "reconcileEnrolments":
			if number == 0 || number > 1000 {
				return Limits{}, invalid
			}
			out.ReconcileEnrolments = int(number) // #nosec G115 -- bounded above.
		case "versionComponents":
			if number == 0 || number > 64 {
				return Limits{}, invalid
			}
			out.VersionComponents = int(number) // #nosec G115 -- bounded above.
		case "versionComponentDigits":
			if number == 0 || number > 18 {
				return Limits{}, invalid
			}
			out.VersionComponentDigits = int(number) // #nosec G115 -- bounded above; 18 digits fit a uint64.
		case "observedVersionBytes":
			if number == 0 || number > 255 {
				return Limits{}, invalid
			}
			out.ObservedVersionBytes = int(number) // #nosec G115 -- bounded above by the target_version column.
		case "liveAssignmentsPerItem":
			if number == 0 || number > 10000 {
				return Limits{}, invalid
			}
			out.LiveAssignmentsPerItem = int(number) // #nosec G115 -- bounded above.
		case "selfServiceDeviceSubmissions":
			if number == 0 || number > 10000 {
				return Limits{}, invalid
			}
			out.SelfServiceDeviceSubmissions = int(number) // #nosec G115 -- bounded above.
		case "selfServiceDeviceWindowSeconds":
			if number < 60 || number > 30*24*60*60 {
				return Limits{}, invalid
			}
			out.SelfServiceDeviceWindow = time.Duration(number) * time.Second // #nosec G115 -- bounded above.
		case "sweepCadenceSeconds", "sweepTickBudgetSeconds", "sweepTargetBudgetSeconds":
			if number == 0 || number > 60 {
				return Limits{}, invalid
			}
			duration := time.Duration(number) * time.Second // #nosec G115 -- bounded above.
			switch key {
			case "sweepCadenceSeconds":
				out.SweepCadence = duration
			case "sweepTickBudgetSeconds":
				out.SweepTickBudget = duration
			case "sweepTargetBudgetSeconds":
				out.SweepTargetBudget = duration
			}
		case "sweepLockBudgetMilliseconds":
			if number == 0 || number > 1000 {
				return Limits{}, invalid
			}
			out.SweepLockBudget = time.Duration(number) * time.Millisecond // #nosec G115 -- bounded above.
		case "sweepHistoryRows":
			if number == 0 || number > 1000 {
				return Limits{}, invalid
			}
			out.SweepHistoryRows = int(number) // #nosec G115 -- bounded above.
		case "sweepInventoryRetrySeconds":
			if number == 0 || number > 60*60 {
				return Limits{}, invalid
			}
			out.SweepInventoryRetry = time.Duration(number) * time.Second // #nosec G115 -- bounded above.
		case "sweepInventoryBytes":
			if number == 0 || number > 64<<20 {
				return Limits{}, invalid
			}
			out.SweepInventoryBytes = int(number) // #nosec G115 -- bounded above.
		case "hostedUrlLifetimeSeconds":
			if number < 60 || number > 30*60 {
				return Limits{}, invalid
			}
			out.HostedURLLifetime = time.Duration(number) * time.Second // #nosec G115 -- bounded above.
		default:
			return Limits{}, invalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(seen) != 22 ||
		out.ZIPDirectoryBytes >= out.ZIPBytes || out.ZIPBytes > out.PackageBytes ||
		out.SweepLockBudget >= out.SweepTargetBudget || out.SweepTargetBudget >= out.SweepTickBudget || out.SweepTickBudget >= out.SweepCadence {
		return Limits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Limits{}, invalid
	}
	return out, nil
}
