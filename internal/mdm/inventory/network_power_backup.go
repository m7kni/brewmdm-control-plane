package inventory

import (
	"math"
	"strings"
	"time"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

const informationPath = "DeviceInformation/QueryResponses/"

// Additional DeviceInformation observations. Apple's generated metadata marks
// the query keys Special Case, so their actual issued rights are explicit here.
var additionalInformation = []struct{ key, kind, right string }{
	{"WiFiMAC", "string", "AllowQueryNetworkInformation"},
	{"BluetoothMAC", "string", "AllowQueryNetworkInformation"},
	{"EthernetMAC", "string", "AllowQueryNetworkInformation"},
	{"HostName", "string", "AllowQueryDeviceInformation"},
	{"LocalHostName", "string", "AllowQueryDeviceInformation"},
	{"BatteryLevel", "number", "AllowQueryDeviceInformation"},
	{"IsCloudBackupEnabled", "boolean", "AllowQueryDeviceInformation"},
	{"LastCloudBackupDate", "date", "AllowQueryDeviceInformation"},
	{"TimeZone", "string", "AllowQueryDeviceInformation"},
}

// AdditionalInformationKinds returns the inventory read kinds by fact path.
func AdditionalInformationKinds() map[string]string {
	kinds := make(map[string]string, len(additionalInformation))
	for _, field := range additionalInformation {
		kinds[informationPath+field.key] = field.kind
	}
	return kinds
}

// AdditionalInformationPaths returns the closed set of paths used for searches.
func AdditionalInformationPaths() []string {
	paths := make([]string, 0, len(additionalInformation))
	for _, field := range additionalInformation {
		paths = append(paths, informationPath+field.key)
	}
	return paths
}

// AcknowledgedInformationJoins connects an f row to its own accepted result.
const AcknowledgedInformationJoins = `
 JOIN mdm_commands command ON command.id=f.command_id AND command.request_type=f.request_type
 JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=f.command_id
 JOIN mdm_command_results r ON r.enrolment_id=q.enrolment_id AND r.command_id=q.command_id AND r.queue_id=q.id AND q.state='acknowledged' AND r.status='Acknowledged'`

// CorrelatedInformationEnrolment selects one live device enrolment for an
// endpoint row. More than one candidate is ambiguous, not a tie to break.
const CorrelatedInformationEnrolment = `SELECT enrolment.id FROM mdm_agent_device_correlations correlation
 JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=correlation.device_channel_id
 WHERE correlation.agent_device_id=endpoint.id AND correlation.status='verified'
 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
 AND (SELECT count(*) FROM mdm_agent_device_correlations c WHERE c.agent_device_id=endpoint.id AND c.status IN ('verified','high'))=1
 AND (SELECT count(*) FROM mdm_enrolments e WHERE e.device_channel_id=correlation.device_channel_id
      AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL)=1`

// InformationSearchText is the searchable display value of an allowlisted f
// row. Keep false distinct from absence and use percent for battery search.
const InformationSearchText = `CASE
 WHEN f.path='DeviceInformation/QueryResponses/BatteryLevel' AND jsonb_typeof(f.value)='number'
  THEN trim_scale((f.value #>> '{}')::numeric * 100)::text || '%'
 WHEN f.path='DeviceInformation/QueryResponses/IsCloudBackupEnabled' AND jsonb_typeof(f.value)='boolean'
  THEN CASE WHEN f.value='true'::jsonb THEN 'iCloud backup enabled' ELSE 'iCloud backup disabled' END
 WHEN jsonb_typeof(f.value)='string' THEN f.value #>> '{}'
 END`

func projectAdditionalInformation(raw []byte, target mdmschema.Target) []Fact {
	if mdmschema.Validate(mdmschema.FamilyCommand, "DeviceInformation", target) != nil {
		return nil
	}
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return nil
	}
	values, _ := root["QueryResponses"].(map[string]any)
	var facts []Fact
	for _, field := range additionalInformation {
		if !informationKeySupported(field.key, target) {
			continue
		}
		value := values[field.key]
		switch field.kind {
		case "string":
			v, ok := value.(string)
			if !ok || len(v) > maxScalarBytes || strings.TrimSpace(v) == "" || strings.ContainsRune(v, '\x00') {
				continue
			}
		case "number":
			// Apple reports a real fraction or -1 when it cannot read the battery.
			v, ok := value.(float64)
			if !ok || math.IsNaN(v) || v < 0 || v > 1 {
				continue
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				continue
			}
		case "date":
			v, ok := value.(time.Time)
			if !ok || v.IsZero() || v.Year() < 1 || v.Year() > 9999 {
				continue
			}
			value = v.UTC()
		}
		facts = append(facts, Fact{Path: informationPath + field.key, Value: value})
	}
	return facts
}

func filterIssuedInformationRights(facts []Fact, rights int64) []Fact {
	out := facts[:0]
	for _, fact := range facts {
		key := strings.TrimPrefix(fact.Path, informationPath)
		if key == fact.Path {
			out = append(out, fact)
			continue
		}
		right := ""
		if networkInformationKey(key) {
			right = "AllowQueryNetworkInformation"
		}
		for _, field := range additionalInformation {
			if field.key == key {
				right = field.right
				break
			}
		}
		if mdmschema.AllowsAccessRight(rights, right) {
			out = append(out, fact)
		}
	}
	return out
}
