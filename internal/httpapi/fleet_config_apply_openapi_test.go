package httpapi

import (
	"encoding/json"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// Apply is published as bearer-only with the exact apply scope; it declares no
// browser capability, and its bounds come from the limits authority.
func TestFleetConfigApplyPublishedContract(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if err := AddFleetConfigApplyOpenAPI(map[string]any{"paths": map[string]any{}}); err == nil {
		t.Fatal("apply OpenAPI published without the bundle schemas")
	}
	document := map[string]any{"paths": map[string]any{}}
	if err := AddFleetConfigOpenAPI(document); err != nil {
		t.Fatal(err)
	}
	if err := AddFleetConfigApplyOpenAPI(document); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var published struct {
		Paths map[string]struct {
			Post struct {
				Security   []map[string]any `json:"security"`
				Scope      string           `json:"x-brewmdm-required-token-scope"`
				Capability *string          `json:"x-brewmdm-browser-capability"`
				Parameters []struct {
					Name     string `json:"name"`
					Required bool   `json:"required"`
					Schema   struct {
						MinLength uint64 `json:"minLength"`
						MaxLength uint64 `json:"maxLength"`
					} `json:"schema"`
				} `json:"parameters"`
			} `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &published); err != nil {
		t.Fatal(err)
	}
	apply, ok := published.Paths["/api/v1/fleet-config/apply"]
	if !ok {
		t.Fatal("apply route unpublished")
	}
	if apply.Post.Scope != "fleet-config:apply" || apply.Post.Capability != nil || len(apply.Post.Security) != 1 || apply.Post.Security[0]["APITokenBearer"] == nil {
		t.Fatalf("apply security %+v scope=%q capability=%v", apply.Post.Security, apply.Post.Scope, apply.Post.Capability)
	}
	found := false
	for _, parameter := range apply.Post.Parameters {
		if parameter.Name == "Idempotency-Key" {
			found = parameter.Required && parameter.Schema.MinLength == limits.IdempotencyKeyMinimumBytes && parameter.Schema.MaxLength == limits.IdempotencyKeyMaximumBytes
		}
	}
	if !found {
		t.Fatal("Idempotency-Key not published from the limits authority")
	}
}
