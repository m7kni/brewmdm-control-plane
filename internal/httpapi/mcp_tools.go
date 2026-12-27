package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type mcpToolDescription struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  map[string]any  `json:"inputSchema"`
	OutputSchema map[string]any  `json:"outputSchema"`
	Annotations  map[string]bool `json:"annotations"`
}

type mcpTool struct {
	description mcpToolDescription
	pattern     string
	scope       apitoken.Scope
	operation   readScopedOperation
	request     func(context.Context, json.RawMessage) (*http.Request, bool)
}

// mcpToolDefinitions is a closed allowlist, not a translation of OpenAPI or
// of all routes that accept bearer tokens. New GETs cannot become tools
// without an explicit entry and the corresponding masked handler.
func mcpToolDefinitions() []mcpTool {
	text := map[string]any{"type": "string"}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	trueOnly := map[string]any{"type": "boolean", "const": true}
	device := map[string]any{"deviceId": map[string]any{"type": "string", "format": "uuid"}}
	return []mcpTool{
		newMCPTool("list_devices", "List one page of masked fleet devices (fleet:read).", "/api/v1/devices", apitoken.FleetRead,
			map[string]any{"cursor": text, "status": enum("active", "revoked"), "liveness": enum("current", "stale", "never-seen"), "retired": trueOnly, "sort": enum("createdAt"), "direction": enum("asc", "desc")}, nil, mcpDeviceListArgs.target),
		newMCPTool("get_device", "Read masked details of one fleet device (fleet:read).", "/api/v1/devices/{deviceId}", apitoken.FleetRead,
			device, []string{"deviceId"}, mcpDeviceArgs.target),
		newMCPTool("list_package_rollups", "Read bounded Homebrew package totals (fleet:read).", "/api/v1/inventory/homebrew/package-rollups", apitoken.FleetRead,
			map[string]any{"kind": enum("formula", "cask"), "search": text, "outdated": trueOnly, "hideDependencies": trueOnly}, []string{"kind"}, mcpPackageArgs.target),
		newMCPTool("list_package_vulnerabilities", "Read bounded package findings without device identifiers (vulnerabilities:read).", "/api/v1/vulnerabilities/packages", apitoken.VulnerabilitiesRead,
			map[string]any{}, nil, func(struct{}) (string, url.Values, bool) { return "", nil, true }),
		newMCPTool("get_effective_policy", "Explain the formula and cask admission policy selected for one device (policy:read).", "/api/v1/devices/{deviceId}/effective-policy", apitoken.PolicyRead,
			device, []string{"deviceId"}, mcpDeviceArgs.target),
	}
}

func newMCPTool[A any](name, description, pattern string, scope apitoken.Scope, fields map[string]any, required []string, target func(A) (string, url.Values, bool)) mcpTool {
	input := map[string]any{"type": "object", "properties": fields, "additionalProperties": false}
	if len(required) != 0 {
		input["required"] = required
	}
	return mcpTool{
		description: mcpToolDescription{
			Name: name, Description: description, InputSchema: input,
			Annotations: map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		},
		pattern: pattern, scope: scope,
		request: func(ctx context.Context, raw json.RawMessage) (*http.Request, bool) {
			if len(raw) == 0 {
				raw = json.RawMessage(`{}`)
			}
			if _, ok := mcpClosedObject(raw, func(key string, value json.RawMessage) bool {
				_, known := fields[key]
				return known && string(value) != "null" && string(value) != `""`
			}); !ok {
				return nil, false
			}
			var args A
			if json.Unmarshal(raw, &args) != nil {
				return nil, false
			}
			deviceID, query, ok := target(args)
			if !ok {
				return nil, false
			}
			// New GET framing, not a clone of the MCP POST. The verified device ID
			// fills only its named slot, and arguments can only form query values.
			path := pattern
			if deviceID != "" {
				route := chi.NewRouteContext()
				route.URLParams.Add("deviceId", deviceID)
				ctx = context.WithValue(ctx, chi.RouteCtxKey, route)
				path = strings.Replace(pattern, "{deviceId}", deviceID, 1)
			}
			r := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path, RawQuery: query.Encode()}}
			return r.WithContext(ctx), true
		},
	}
}

type mcpDeviceListArgs struct {
	Cursor    string `json:"cursor"`
	Status    string `json:"status"`
	Liveness  string `json:"liveness"`
	Retired   *bool  `json:"retired"`
	Sort      string `json:"sort"`
	Direction string `json:"direction"`
}

func (a mcpDeviceListArgs) target() (string, url.Values, bool) {
	if a.Retired != nil && !*a.Retired {
		return "", nil, false
	}
	query := mcpQuery(map[string]string{"cursor": a.Cursor, "status": a.Status, "liveness": a.Liveness, "sort": a.Sort, "direction": a.Direction})
	if a.Retired != nil {
		query.Set("retired", "true")
	}
	return "", query, true
}

type mcpDeviceArgs struct {
	DeviceID string `json:"deviceId"`
}

func (a mcpDeviceArgs) target() (string, url.Values, bool) {
	return a.DeviceID, nil, canonicalid.Valid(a.DeviceID)
}

type mcpPackageArgs struct {
	Kind             string `json:"kind"`
	Search           string `json:"search"`
	Outdated         *bool  `json:"outdated"`
	HideDependencies *bool  `json:"hideDependencies"`
}

func (a mcpPackageArgs) target() (string, url.Values, bool) {
	if !validPackageKind(a.Kind) || a.Outdated != nil && !*a.Outdated || a.HideDependencies != nil && !*a.HideDependencies {
		return "", nil, false
	}
	query := mcpQuery(map[string]string{"kind": a.Kind, "search": a.Search})
	if a.Outdated != nil {
		query.Set("outdated", "true")
	}
	if a.HideDependencies != nil {
		query.Set("hideDependencies", "true")
	}
	return "", query, true
}

func mcpQuery(fields map[string]string) url.Values {
	query := url.Values{}
	for key, value := range fields {
		if value != "" {
			query.Set(key, value)
		}
	}
	return query
}
