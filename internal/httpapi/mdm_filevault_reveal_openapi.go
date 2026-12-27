package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
)

func addMDMFileVaultRevealOpenAPI(document map[string]any, agentApproval bool) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	device := map[string]any{"name": "deviceChannelId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}}
	reason := map[string]any{"type": "string", "enum": audit.MDMSecretRevealReasonCodes}
	refusals := func(success map[string]any) map[string]any {
		return map[string]any{"200": success, "400": map[string]any{"description": "Invalid request or reason code"}, "401": map[string]any{"description": "Invalid browser session"}, "403": map[string]any{"description": "One generic refusal for everything after admission: capability, step-up proof, target, custody or deadline. The one exception is the clone-flagged credential code, which depends only on the operator's own credential."}, "503": map[string]any{"description": "Dependency unavailable, or a reveal commit that failed or whose outcome is unknown; never retryable"}}
	}
	generation := map[string]any{"type": "integer", "minimum": 1}
	revealed := closedOpenAPIObject([]string{"deviceChannelId", "recoveryKey", "prkGeneration", "escrowedAt", "state", "previousRecoveryKey", "previousGeneration"}, map[string]any{
		"deviceChannelId": map[string]any{"type": "string"}, "recoveryKey": map[string]any{"type": "string"}, "prkGeneration": generation,
		"escrowedAt": map[string]any{"type": "string", "format": "date-time"}, "state": map[string]any{"type": "string"},
		"previousRecoveryKey": map[string]any{"type": "null"}, "previousGeneration": map[string]any{"type": "null"},
	})
	paths[mdmFileVaultRevealPath] = map[string]any{"post": map[string]any{
		"summary": "Reveal a FileVault personal recovery key",
		"security": []map[string]any{{
			"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{},
		}},
		"description":  "Requires device-secrets.reveal and the session's shared step-up window (elevated mode): a step-up proof inside the fresh-authentication lifetime, an Owner's from the native Owner credential; an aged proof is refused 403 step-up-required and the console confirms in place, after which further reveals in the window do not ask again. Only the current key attested in the device's live authentication generation is ever returned. One mdm.filevault.prk-revealed audit event with no key material and revealed_since_rotation commit before the key is returned. The response is never cached.",
		"x-capability": string(filevault.RevealCapability),
		"parameters":   []any{device},
		"requestBody":  map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"reasonCode"}, "properties": map[string]any{"reasonCode": reason}}}}},
		"responses":    refusals(map[string]any{"description": "The escrowed recovery key", "content": map[string]any{"application/json": map[string]any{"schema": revealed}}}),
	}}
	if agentApproval {
		addFileVaultApprovalOpenAPI(paths, reason, generation)
	}
}

func addFileVaultApprovalOpenAPI(paths map[string]any, reason, generation map[string]any) {
	id := map[string]any{"type": "string", "format": "uuid"}
	stamp := map[string]any{"type": "string", "format": "date-time"}
	word := map[string]any{"type": "string"}
	review := closedOpenAPIObject([]string{"action", "credentialId", "reasonCode"}, map[string]any{
		"action": map[string]any{"const": "review"}, "credentialId": id, "reasonCode": reason,
	})
	approve := closedOpenAPIObject([]string{"action", "reviewId"}, map[string]any{"action": map[string]any{"const": "approve"}, "reviewId": id})
	result := func(description string, schema map[string]any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	paths[mdmFileVaultRevealApprovalPath] = map[string]any{"post": map[string]any{
		"summary":     "Review or confirm one agent FileVault reveal",
		"description": "Browser only. The credential's issuer, an Owner or Admin with recent confirmation, reviews one device and key generation, then confirms the draft in the same session. No custody is opened. The approval expires and may be used only once by the reviewed credential.",
		"parameters":  browserSessionParameters([]any{map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": id}}, true),
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"requestBody": jsonRequest(map[string]any{"oneOf": []any{review, approve}}),
		"responses": map[string]any{
			"200": result("Uncached review, without key material", closedOpenAPIObject([]string{"reviewId", "credentialId", "credentialName", "enrolmentId", "deviceChannelId", "reasonCode", "prkGeneration", "escrowedAt", "lastConfirmedAt", "expiresAt"}, map[string]any{
				"reviewId": id, "credentialId": id, "credentialName": word, "enrolmentId": id, "deviceChannelId": word,
				"reasonCode": reason, "prkGeneration": generation, "escrowedAt": stamp, "lastConfirmedAt": stamp, "expiresAt": stamp,
			})),
			"201": result("Uncached one-use reference", closedOpenAPIObject([]string{"approvalId", "expiresAt"}, map[string]any{"approvalId": id, "expiresAt": stamp})),
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "Refused; step-up-required when only the Owner or Admin confirmation has aged"},
			"503": map[string]any{"description": "Unavailable or unknown commit outcome; not retryable"},
		},
	}}
}
