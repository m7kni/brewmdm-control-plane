package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/targetplatform"

// skippedTargetsSchema is the group members an action left out, and why. It is
// absent when none were.
func skippedTargetsSchema() map[string]any {
	return map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"endpointId", "reason"}, map[string]any{
		"endpointId": map[string]any{"type": "string", "format": "uuid"},
		"reason":     map[string]any{"type": "string", "enum": []string{targetplatform.SkipReasonPlatform}},
	})}
}
