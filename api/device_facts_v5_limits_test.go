package adminapi

import (
	_ "embed"
	"encoding/json"
	"maps"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

//go:embed device-facts-v5-limits.v1.json
var ubuntuReportLimits []byte

func TestConsoleDeviceFactsV5LimitsMatchPinnedProtocol(t *testing.T) {
	var limits map[string]uint64
	if err := json.Unmarshal(ubuntuReportLimits, &limits); err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{
		"outerIngressBytes":            protocol.DeviceFactsV5OuterIngressBytes,
		"nestingDepth":                 protocol.DeviceFactsV5NestingDepth,
		"aggregateJsonNodes":           protocol.DeviceFactsV5AggregateJsonNodes,
		"maximumUpdates":               protocol.DeviceFactsV5MaximumUpdates,
		"packageNameUtf8Bytes":         protocol.DeviceFactsV5PackageNameUtf8Bytes,
		"packageArchitectureUtf8Bytes": protocol.DeviceFactsV5PackageArchitectureUtf8Bytes,
		"packageVersionUtf8Bytes":      protocol.DeviceFactsV5PackageVersionUtf8Bytes,
		"maximumAssessmentAgeSeconds":  protocol.DeviceFactsV5MaximumAssessmentAgeSeconds,
		"maximumIndexLifetimeSeconds":  protocol.DeviceFactsV5MaximumIndexLifetimeSeconds,
	}
	if !maps.Equal(limits, want) {
		t.Fatalf("Ubuntu report bounds %v differ from the pinned protocol %v", limits, want)
	}
}
