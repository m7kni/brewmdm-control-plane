package groups

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

var informationPredicates = []struct {
	name, key string
	option    PredicateOption
}{
	{"wifi_mac", "WiFiMAC", PredicateOption{Label: "Wi-Fi MAC address", Category: "Network", ValueKind: "text", Operators: textOperators}},
	{"bluetooth_mac", "BluetoothMAC", PredicateOption{Label: "Bluetooth MAC address", Category: "Network", ValueKind: "text", Operators: textOperators}},
	{"ethernet_mac", "EthernetMAC", PredicateOption{Label: "Ethernet MAC address", Category: "Network", ValueKind: "text", Operators: textOperators}},
	{"hostname", "HostName", PredicateOption{Label: "Hostname", Category: "Network", ValueKind: "text", Operators: textOperators}},
	{"local_hostname", "LocalHostName", PredicateOption{Label: "Local hostname", Category: "Network", ValueKind: "text", Operators: textOperators}},
	{"battery_level_percent", "BatteryLevel", PredicateOption{Label: "Battery level", Category: "Hardware", ValueKind: "number", Unit: "%", Operators: numericOperators}},
	{"icloud_backup_enabled", "IsCloudBackupEnabled", PredicateOption{Label: "iCloud backup enabled", Category: "Device", ValueKind: "boolean", Operators: []string{"equals"}, Choices: booleanChoices}},
	{"last_icloud_backup_date", "LastCloudBackupDate", PredicateOption{Label: "Last iCloud backup date (UTC)", Category: "Device", ValueKind: "date", Operators: numericOperators}},
}

const informationPathPrefix = "DeviceInformation/QueryResponses/"

func informationOptions(options []PredicateOption) []PredicateOption {
	for _, spec := range informationPredicates {
		option := spec.option
		option.Fact = spec.name
		option.Source = "MDM: acknowledged DeviceInformation " + spec.key + ". A missing or stale report is unknown."
		options = append(options, option)
	}
	return options
}

func informationPredicate(fact string) (key, kind string) {
	for _, spec := range informationPredicates {
		if spec.name == fact {
			return spec.key, spec.option.ValueKind
		}
	}
	return "", ""
}

func validInformationPredicate(p Predicate, kind string) bool {
	if p.Package != "" {
		return false
	}
	switch kind {
	case "text":
		return true
	case "boolean":
		return p.Value == "true" || p.Value == "false"
	case "number":
		v, err := strconv.ParseFloat(p.Value, 64)
		return err == nil && gigabytesPattern.MatchString(p.Value) && v <= 100
	case "date":
		_, err := time.Parse(time.DateOnly, p.Value)
		return err == nil
	}
	return false
}

func matchInformationPredicate(raw json.RawMessage, p Predicate, kind string) matchResult {
	if len(raw) == 0 {
		return matchUnknown
	}
	switch kind {
	case "text":
		var value string
		if json.Unmarshal(raw, &value) == nil {
			return matchText(value, p)
		}
	case "number":
		var value *float64
		threshold, err := strconv.ParseFloat(p.Value, 64)
		if err == nil && json.Unmarshal(raw, &value) == nil && value != nil && *value >= 0 && *value <= 1 {
			return compareOrdered(compareFloat(*value, threshold/100), p.Op)
		}
	case "boolean":
		var value *bool
		if json.Unmarshal(raw, &value) == nil && value != nil {
			return matchBool(strconv.FormatBool(*value) == p.Value)
		}
	case "date":
		var value time.Time
		if json.Unmarshal(raw, &value) == nil && !value.IsZero() {
			return compareOrdered(strings.Compare(value.UTC().Format(time.DateOnly), p.Value), p.Op)
		}
	}
	return matchUnknown
}

type informationReading struct {
	value      json.RawMessage
	observedAt time.Time
}

// Look up the requested paths under each enrolment's inventory index. The
// primary key permits at most one row per path. Bounding the lateral read
// keeps unrelated app inventories out of the scan, even for a large roster.
const agentlessInformationSQL = `SELECT info.enrolment_id,info.path,info.value,info.observed_at
 FROM unnest($2::uuid[]) subject(id)
 CROSS JOIN LATERAL (
   SELECT f.enrolment_id,f.path,f.value,f.observed_at
   FROM mdm_inventory_facts f` + mdminventory.AcknowledgedInformationJoins + `
   WHERE f.enrolment_id=subject.id AND f.request_type='DeviceInformation' AND f.path=ANY($1::text[])
   LIMIT cardinality($1::text[])
 ) info`

func readMDMInformationPredicates(ctx context.Context, tx pgx.Tx, subjects []uuid.UUID, correlated bool) (map[uuid.UUID]map[string]informationReading, error) {
	statement := agentlessInformationSQL
	args := []any{mdminventory.AdditionalInformationPaths(), subjects}
	if correlated {
		statement = `SELECT endpoint.id,f.path,f.value,f.observed_at FROM managed_endpoints endpoint
   CROSS JOIN LATERAL (` + mdminventory.CorrelatedInformationEnrolment + `) enrolment
   JOIN mdm_inventory_facts f ON f.enrolment_id=enrolment.id` + mdminventory.AcknowledgedInformationJoins + `
   WHERE endpoint.status='active' AND endpoint.platform='macos' AND f.request_type='DeviceInformation' AND f.path=ANY($1::text[])
   AND ($2::uuid[] IS NULL OR endpoint.id=ANY($2::uuid[]))`
	}
	rows, err := tx.Query(ctx, statement, args...)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	result := make(map[uuid.UUID]map[string]informationReading)
	for rows.Next() {
		var id uuid.UUID
		var path string
		var reading informationReading
		if err := rows.Scan(&id, &path, &reading.value, &reading.observedAt); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		if result[id] == nil {
			result[id] = map[string]informationReading{}
		}
		result[id][strings.TrimPrefix(path, informationPathPrefix)] = reading
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, nil
}

func (facts *CurrentFacts) loadMDMInformation(readings map[string]informationReading, opts verdictReadOptions, now time.Time) {
	if len(readings) == 0 {
		return
	}
	facts.mdmInformationValues = make(map[string]json.RawMessage, len(readings))
	facts.mdmInformationStale = make(map[string]bool)
	for key, reading := range readings {
		if reading.observedAt.After(now) {
			continue
		}
		if opts.current(reading.observedAt, now, mdminventory.StorageMaximumAge()) {
			facts.mdmInformationValues[key] = reading.value
		} else {
			facts.mdmInformationStale[key] = true
		}
	}
}
