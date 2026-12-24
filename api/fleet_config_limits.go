package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"time"
)

//go:embed fleet-config-limits.v1.json
var fleetConfigLimitsV1Source []byte

// FleetConfigLimits contains only scalar values. FleetConfigLimitsV1 returns an
// independent value: no caller can mutate the embedded authority or another
// consumer's bounds. Display names/descriptions continue to use LimitsV1's
// existing DeviceGroupNameUTF8Bytes/DeviceGroupDescriptionUTF8Bytes authority.
// Rule depth/predicate bounds remain owned by the unchanged groups domain.
type FleetConfigLimits struct {
	ResourceFiles               uint64 `json:"resourceFiles"`
	RootBytes                   uint64 `json:"rootBytes"`
	ResourceBytes               uint64 `json:"resourceBytes"`
	BundleBytes                 uint64 `json:"bundleBytes"`
	TransportBytes              uint64 `json:"transportBytes"`
	JSONDepth                   uint64 `json:"jsonDepth"`
	GeneralStringUTF8Bytes      uint64 `json:"generalStringUtf8Bytes"`
	ResourceKeyASCIIBytes       uint64 `json:"resourceKeyAsciiBytes"`
	FilenameSlugASCIIBytes      uint64 `json:"filenameSlugAsciiBytes"`
	SourceRevisionHexBytes      uint64 `json:"sourceRevisionHexBytes"`
	BrewfileEntries             uint64 `json:"brewfileEntries"`
	BrewfileComponentASCIIBytes uint64 `json:"brewfileComponentAsciiBytes"`
	SnapshotRowsPerKind         uint64 `json:"snapshotRowsPerKind"`
	SnapshotRowsTotal           uint64 `json:"snapshotRowsTotal"`
	// StaticGroupMembers is the most devices one static group holds, agents and
	// agentless enrolments together. That many must fit every budget here and
	// the response limit, each named by its longest identifier or serial number.
	StaticGroupMembers         uint64 `json:"staticGroupMembers"`
	PlanAppRemovals            uint64 `json:"planAppRemovals"`
	PlanLifetimeSeconds        uint64 `json:"planLifetimeSeconds"`
	DomainReadTimeoutSeconds   uint64 `json:"domainReadTimeoutSeconds"`
	ApplyTimeoutSeconds        uint64 `json:"applyTimeoutSeconds"`
	IdempotencyKeyMinimumBytes uint64 `json:"idempotencyKeyMinimumBytes"`
	IdempotencyKeyMaximumBytes uint64 `json:"idempotencyKeyMaximumBytes"`
	BrowserRequestsPerWindow   uint64 `json:"browserRequestsPerWindow"`
	BrowserWindowSeconds       uint64 `json:"browserWindowSeconds"`
	BrowserMaximumSessions     uint64 `json:"browserMaximumSessions"`
}

func FleetConfigLimitsV1() (FleetConfigLimits, error) {
	return parseFleetConfigLimits(fleetConfigLimitsV1Source)
}

// FileBase64Bytes derives the largest padded file field without making a
// second authority for root/resource byte ceilings.
func (l FleetConfigLimits) FileBase64Bytes() int {
	maximum := max(l.RootBytes, l.ResourceBytes)
	return base64.StdEncoding.EncodedLen(int(maximum)) // #nosec G115 -- parseFleetConfigLimits bounds both values far below MaxInt.
}
func (l FleetConfigLimits) MaximumPlanEntries() uint64 { return l.SnapshotRowsTotal + l.ResourceFiles }

// StaticMembershipsTotal is the most members that the static groups of one
// bundle hold together: as many as BundleBytes has room for by identifier. A
// reader checks it before it reads any member.
func (l FleetConfigLimits) StaticMembershipsTotal() uint64 {
	return l.BundleBytes / uint64(len(`"00000000-0000-0000-0000-000000000000",`))
}

// SavedPlanBytes is the most that a saved plan takes: the bundle, and every
// resource once more as it was before and as it is after.
func (l FleetConfigLimits) SavedPlanBytes() uint64 { return 3 * l.TransportBytes }

func parseFleetConfigLimits(source []byte) (FleetConfigLimits, error) {
	invalid := errors.New("fleet configuration limits are invalid")
	decoder := json.NewDecoder(bytes.NewReader(source))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return FleetConfigLimits{}, invalid
	}
	limits := FleetConfigLimits{}
	value := reflect.ValueOf(&limits).Elem()
	typ := value.Type()
	fields := map[string]int{}
	for i := 0; i < typ.NumField(); i++ {
		fields[typ.Field(i).Tag.Get("json")] = i
	}
	seen := map[string]bool{}
	version := false
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return FleetConfigLimits{}, invalid
		}
		seen[key] = true
		var number uint64
		if err = decoder.Decode(&number); err != nil {
			return FleetConfigLimits{}, invalid
		}
		if key == "formatVersion" {
			if number != 1 {
				return FleetConfigLimits{}, invalid
			}
			version = true
			continue
		}
		i, ok := fields[key]
		if !ok || number == 0 || number >= uint64(^uint(0)>>1) {
			return FleetConfigLimits{}, invalid
		}
		value.Field(i).SetUint(number)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !version || len(seen) != len(fields)+1 {
		return FleetConfigLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return FleetConfigLimits{}, invalid
	}
	// Validate representability of derived arithmetic, never invent fallback
	// values. Every consumer uses native lengths, SQL signed counts or durations.
	maximum := max(limits.RootBytes, limits.ResourceBytes)
	maxInt := uint64(^uint(0) >> 1)
	if maximum > (maxInt/4)*3-2 || limits.TransportBytes > maxInt/3-1 || limits.StaticGroupMembers > limits.StaticMembershipsTotal() || limits.SnapshotRowsTotal > maxInt-limits.ResourceFiles || limits.FilenameSlugASCIIBytes <= limits.ResourceKeyASCIIBytes+uint64(len("--.json")) || limits.IdempotencyKeyMinimumBytes > limits.IdempotencyKeyMaximumBytes || limits.IdempotencyKeyMaximumBytes > limits.GeneralStringUTF8Bytes {
		return FleetConfigLimits{}, invalid
	}
	for _, seconds := range []uint64{limits.PlanLifetimeSeconds, limits.DomainReadTimeoutSeconds, limits.ApplyTimeoutSeconds, limits.BrowserWindowSeconds} {
		if seconds > uint64(math.MaxInt64)/uint64(time.Second) {
			return FleetConfigLimits{}, invalid
		}
	}
	return limits, nil
}
