package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// addEffectivePolicyExplainerOpenAPI is called by the integration-owned
// router only when the corresponding owner route is mounted.
func AddEffectivePolicyExplainerOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	security, schemas := openAPIComponents(document)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableTimestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	group := closedOpenAPIObject([]string{"id", "name"}, map[string]any{"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}})
	brewfile := closedOpenAPIObject([]string{"id", "name"}, map[string]any{"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"}})
	source := closedOpenAPIObject([]string{"policyRevision", "selector", "group", "brewfiles"}, map[string]any{
		"policyRevision": map[string]any{"type": "integer", "minimum": 1}, "selector": map[string]any{"enum": []string{"fleet", "device", "group"}}, "group": map[string]any{"oneOf": []any{group, map[string]any{"type": "null"}}}, "brewfiles": map[string]any{"type": "array", "items": brewfile},
	})
	entry := closedOpenAPIObject([]string{"path", "value", "source"}, map[string]any{"path": map[string]any{"type": "string", "minLength": 1}, "value": map[string]any{}, "source": source})
	tapIdentity := map[string]any{"type": "string", "minLength": 1}
	tapReport := closedOpenAPIObject([]string{"state", "observedAt", "receivedAt", "appliedTaps"}, map[string]any{
		"state": map[string]any{"enum": []string{protocol.TapTrustApplicationReportV2StateVerified, protocol.TapTrustApplicationReportV2StateUnavailable}}, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "receivedAt": map[string]any{"type": "string", "format": "date-time"},
		"appliedTaps": map[string]any{"type": []string{"array", "null"}, "items": tapIdentity},
	})
	tapTrust := closedOpenAPIObject([]string{"supported", "unsupportedReason", "delivered", "taps", "refused", "report"}, map[string]any{
		"unsupportedReason": map[string]any{"description": "Why the device gets no trusted taps. It says nothing about group version locks. Null when supported.", "enum": []any{
			policy.TapTrustAgentNotReady, policy.TapTrustMacNotProven, policy.TapTrustPairingWithdrawn, policy.TapTrustTokenContested, policy.TapTrustEnrolmentChanged, policy.TapTrustLinkNotVerified, nil,
		}},
		"supported": map[string]any{"type": "boolean"}, "delivered": map[string]any{"type": "boolean"},
		"taps": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"identity", "remote", "sources", "brewfiles"}, map[string]any{
			"identity": tapIdentity, "remote": map[string]any{"type": "string", "format": "uri"}, "brewfiles": map[string]any{"type": "array", "items": brewfile},
			"sources": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"enum": []string{string(taptrust.SourcePolicy), string(taptrust.SourceBrewfile)}}},
		})},
		"refused": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"identity", "reason"}, map[string]any{
			"identity": tapIdentity, "reason": map[string]any{"enum": []string{string(taptrust.ReasonRemoteAbsent), string(taptrust.ReasonRemoteUnreadable), string(taptrust.ReasonRemoteNotPublic), string(taptrust.ReasonRemoteConflict), string(taptrust.ReasonLimit)}},
		})},
		"report": map[string]any{"oneOf": []any{tapReport, map[string]any{"type": "null"}}},
	})
	schemas["EffectivePolicyExplanationV1"] = closedOpenAPIObject([]string{"deviceId", "baselineRevision", "effectiveRevision", "lastAcknowledgedAt", "source", "entries", "tapTrust"}, map[string]any{
		"tapTrust": tapTrust,
		"deviceId": map[string]any{"type": "string", "format": "uuid"}, "baselineRevision": map[string]any{"type": "integer", "minimum": 1}, "effectiveRevision": map[string]any{"oneOf": []any{map[string]any{"type": "integer", "minimum": 1}, map[string]any{"type": "null"}}}, "lastAcknowledgedAt": nullableTimestamp, "source": source, "entries": map[string]any{"type": "array", "items": entry},
		"omitted": map[string]any{"type": "array", "description": "What the baseline holds and this device's platform does not take, such as cask terms on a Linux device. Absent when nothing is left out.", "items": closedOpenAPIObject([]string{"path", "value", "reason"}, map[string]any{"path": map[string]any{"type": "string", "minLength": 1}, "value": map[string]any{}, "reason": map[string]any{"enum": []string{targetplatform.SkipReasonPlatform}}})},
	})
	paths["/api/v1/devices/{deviceId}/effective-policy"] = map[string]any{"get": map[string]any{
		"summary": "Explain the exact signed-policy baseline selected for one device", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
		"responses":  map[string]any{"200": map[string]any{"description": "Effective policy explanation", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": ref("EffectivePolicyExplanationV1")}}}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Not found"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	addBrowserSessionPaths(document, paths)
}
