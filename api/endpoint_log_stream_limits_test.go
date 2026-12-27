package adminapi

import (
	_ "embed"
	"encoding/json"
	"testing"

	endpointlogcontract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

//go:embed endpoint-log-stream-limits.v1.json
var endpointLogStreamLimitsV1Source []byte

// The console cannot read the protocol module, so it reads these bounds here.
func TestEndpointLogStreamLimitsMatchThePinnedProtocol(t *testing.T) {
	var limits struct {
		ConfigurationMaximumLifetimeSeconds uint64 `json:"configurationMaximumLifetimeSeconds"`
		QueryMaximumWindowSeconds           uint64 `json:"queryMaximumWindowSeconds"`
		QueryMaximumRecords                 uint64 `json:"queryMaximumRecords"`
	}
	if err := json.Unmarshal(endpointLogStreamLimitsV1Source, &limits); err != nil {
		t.Fatal(err)
	}
	if limits.ConfigurationMaximumLifetimeSeconds != endpointlogcontract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds ||
		limits.QueryMaximumWindowSeconds != endpointlogcontract.EndpointLogStreamV1QueryMaximumWindowSeconds ||
		limits.QueryMaximumRecords != endpointlogcontract.EndpointLogStreamV1BatchRecords {
		t.Fatalf("endpoint-log-stream-limits.v1.json = %#v does not match the pinned protocol", limits)
	}
}
