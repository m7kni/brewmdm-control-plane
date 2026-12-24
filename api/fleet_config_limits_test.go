package adminapi

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestFleetLimitsAuthorityIsClosedAndRepresentable(t *testing.T) {
	if _, err := FleetConfigLimitsV1(); err != nil {
		t.Fatal(err)
	}
	corrupt := func(field, value string) []byte {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(fleetConfigLimitsV1Source, &fields); err != nil {
			t.Fatal(err)
		}
		fields[field] = json.RawMessage(value)
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, source := range [][]byte{
		corrupt("resourceFiles", "0"),
		corrupt("resourceFiles", "null"),
		bytes.Replace(fleetConfigLimitsV1Source, []byte(`"resourceFiles"`), []byte(`"ResourceFiles"`), 1),
		bytes.Replace(fleetConfigLimitsV1Source, []byte(`{`), []byte(`{"resourceFiles":1,`), 1),
		corrupt("formatVersion", "2"),
		corrupt("staticGroupMembers", "300000"),
		corrupt("rootBytes", "9223372036854775807"),
		corrupt("planLifetimeSeconds", "9223372036854775806"),
		corrupt("applyTimeoutSeconds", "9223372036854775806"),
		corrupt("idempotencyKeyMinimumBytes", "129"),
		[]byte(strings.TrimSpace(string(fleetConfigLimitsV1Source)) + ` {}`),
	} {
		if _, err := parseFleetConfigLimits(source); err == nil {
			t.Fatal("invalid authority accepted")
		}
	}
}
