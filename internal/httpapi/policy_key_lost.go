package httpapi

import (
	"errors"
	"net/http"

	operationcampaign "github.com/m7kni/brewmdm-control-plane/internal/campaign"

	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

// writePolicyKeyLost answers a request whose every Mac holds a lost key. It
// reports whether err was that.
func writePolicyKeyLost(writer http.ResponseWriter, err error) bool {
	if !errors.Is(err, policy.ErrPolicyKeyLost) {
		return false
	}
	writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
		"error": policy.LeftOutPolicyKeyLost,
		"cause": "The server lost the policy signing key that every selected Mac accepts, so it cannot send them work. Uninstall the agent on each Mac, then enrol it again.",
	})
	return true
}

func leftOutOpenAPI() map[string]any {
	return map[string]any{
		"type": "array", "minItems": 1, "maxItems": operationcampaign.MaximumTargets(),
		"description": "Only on creation: the requested Macs that were left out. policy-key-lost means the server lost the policy signing key that Mac accepts.",
		"items": closedOpenAPIObject([]string{"endpointId", "reason"}, map[string]any{
			"endpointId": map[string]any{"type": "string", "format": "uuid"}, "reason": map[string]any{"const": policy.LeftOutPolicyKeyLost},
		}),
	}
}
