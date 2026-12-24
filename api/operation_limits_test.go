package adminapi

import (
	_ "embed"
	"encoding/json"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

//go:embed operation-limits.v1.json
var operationLimitsV1Source []byte

// The console cannot read the protocol module, so it reads these two bounds here.
func TestOperationLimitsMatchThePinnedProtocol(t *testing.T) {
	var limits struct {
		OperationTargets                    uint64 `json:"operationTargets"`
		CampaignStageBasisPointsDenominator uint64 `json:"campaignStageBasisPointsDenominator"`
	}
	if err := json.Unmarshal(operationLimitsV1Source, &limits); err != nil {
		t.Fatal(err)
	}
	if limits.OperationTargets != uint64(protocol.OperationCommandOperationTargets) ||
		limits.CampaignStageBasisPointsDenominator != uint64(protocol.OperationCampaignV1StagedRatioBasisPointsDenominator) {
		t.Fatalf("operation-limits.v1.json = %#v does not match the pinned protocol", limits)
	}
}
