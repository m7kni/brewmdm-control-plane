package httpapi

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// The classified errors of the operation and campaign routes keep the Linux
// reason as far as the public response.
func TestLinuxTargetRefusalKeepsItsReason(t *testing.T) {
	refused := fmt.Errorf("%w: %w", command.ErrConflict, targetplatform.ErrLinux)
	for name, err := range map[string]error{
		"store":     refused,
		"operation": classifyOwnerOperationCommandError(refused),
		"campaign":  classifyOwnerCampaignError(refused),
	} {
		failure := ResolveFailure(FailureSet{State: err})
		if failure.Status != http.StatusConflict || failure.Cause != linuxTargetCause {
			t.Errorf("%s failure = %#v", name, failure)
		}
	}
}
