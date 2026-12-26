package httpapi

// addMDMInactiveRetirementOpenAPI documents reviewed retirement of inactive
// enrolments. Composition calls it beside addMDMEnrolmentLifecycleOpenAPI.
func addMDMInactiveRetirementOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	id := map[string]any{"type": "string", "format": "uuid", "description": "Canonical non-zero UUID text."}
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": "Z$"}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	integer := func(minimum int) map[string]any { return map[string]any{"type": "integer", "minimum": minimum} }
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	schemas["MDMInactiveRetirementSettings"] = closedOpenAPIObject([]string{"thresholdDays", "excludedGroupIds", "revision", "updatedAt", "updatedByOwnerUserId"}, map[string]any{
		"thresholdDays":        map[string]any{"type": "integer", "minimum": 0, "description": "Days without any MDM connection before an enrolment becomes a candidate (the newest Authenticate, TokenUpdate or connect, Idle polls included). 0 means off (the default); otherwise it lies within minimumDays and maximumDays."},
		"excludedGroupIds":     map[string]any{"type": "array", "uniqueItems": true, "items": id, "description": "Static device groups whose members are never offered for retirement."},
		"revision":             integer(0),
		"updatedAt":            nullable(timestamp),
		"updatedByOwnerUserId": nullable(id),
	})
	schemas["MDMInactiveRetirementSettingsResponse"] = closedOpenAPIObject([]string{"schemaVersion", "settings", "minimumDays", "maximumDays"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "settings": ref("MDMInactiveRetirementSettings"), "minimumDays": integer(1), "maximumDays": integer(1),
	})
	schemas["MDMInactiveRetirementSettingsRequest"] = closedOpenAPIObject([]string{"thresholdDays", "excludedGroupIds", "expectedRevision"}, map[string]any{
		"thresholdDays": integer(0), "excludedGroupIds": map[string]any{"type": "array", "uniqueItems": true, "items": id}, "expectedRevision": map[string]any{"type": "integer", "minimum": 0, "description": "The revision last read; a stale value is a 409."},
	})
	schemas["MDMInactiveRetirementCandidate"] = closedOpenAPIObject([]string{"enrolmentId", "platform", "lastSeenAt", "inactiveDays"}, map[string]any{
		"enrolmentId": id, "platform": nullable(map[string]any{"type": "string", "enum": []string{"macos", "ios", "tvos", "visionos", "watchos"}}), "lastSeenAt": timestamp, "inactiveDays": integer(0),
	})
	schemas["MDMInactiveRetirementCandidates"] = closedOpenAPIObject([]string{"schemaVersion", "enabled", "thresholdDays", "evaluatedAt", "cutoff", "candidates", "truncated", "withheldUnprovenMembership"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "enabled": map[string]any{"type": "boolean"}, "thresholdDays": integer(0), "evaluatedAt": timestamp, "cutoff": nullable(timestamp),
		"candidates": map[string]any{"type": "array", "items": ref("MDMInactiveRetirementCandidate")}, "truncated": map[string]any{"type": "boolean"},
		"withheldUnprovenMembership": map[string]any{"type": "integer", "minimum": 0, "description": "Inactive enrolments held back because an exclusion is configured and their group membership cannot be proven."},
	})
	schemas["MDMInactiveRetirementConfirmRequest"] = closedOpenAPIObject([]string{"enrolmentIds"}, map[string]any{
		"enrolmentIds": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": id, "description": "Reviewed candidate enrolment UUIDs the administrator confirms."},
	})
	schemas["MDMInactiveRetirementOutcome"] = closedOpenAPIObject([]string{"enrolmentId", "outcome"}, map[string]any{
		"enrolmentId": id, "outcome": map[string]any{"enum": []string{"retired", "skipped", "not-attempted"}},
		"reason":  map[string]any{"type": "string", "enum": []string{"checked-in-since", "already-retired", "excluded", "membership-unproven", "ineligible", "retirement-refused", "threshold-off", "forbidden", "unavailable"}},
		"receipt": ref("MDMEnrolmentRetirementReceipt"),
	})
	schemas["MDMInactiveRetirementConfirmResponse"] = closedOpenAPIObject([]string{"schemaVersion", "evaluatedAt", "outcomes"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "evaluatedAt": timestamp, "outcomes": map[string]any{"type": "array", "items": ref("MDMInactiveRetirementOutcome")},
		"halted": map[string]any{"type": "string", "enum": []string{"forbidden", "unavailable"}, "description": "Present when the remaining enrolments were not attempted. After a committed retirement a lost session is reported here with a 200 so the administrator sees what was retired; with nothing retired it is a 403."},
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie; required on GET too."}
	fetchSite := map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
	fetchMode := map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Exact configured canonical HTTPS console origin."}
	key := map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 128}, "description": "Exactly one visible ASCII value without commas or spaces. Each enrolment's retirement derives its own key from it."}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	operation := func(summary, description string, parameters []map[string]any, request, response string, extra map[string]any) map[string]any {
		op := map[string]any{"summary": summary, "description": description + " Requires native Owner or Admin authority on the signed-in session on every request (no passkey step-up); OIDC, recovery, disabled, revoked or expired sessions are denied. No response is cached.", "security": security, "parameters": parameters,
			"responses": map[string]any{"200": map[string]any{"description": "OK", "content": map[string]any{"application/json": map[string]any{"schema": ref(response)}}, "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}}}}
		if request != "" {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(request)}}}
		}
		codes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"}
		for status, code := range extra {
			codes[status] = code.(string)
		}
		addOpenAPIErrorSchemas(op, codes)
		return op
	}
	readHeaders := func() []map[string]any { return []map[string]any{csrf, fetchSite, fetchMode} }
	writeHeaders := func(withKey bool) []map[string]any {
		parameters := []map[string]any{csrf, origin, fetchSite, fetchMode, {"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}}}
		if withKey {
			parameters = append(parameters, key)
		}
		return parameters
	}
	paths[mdmInactiveRetirementSettingsPath] = map[string]any{
		"get": operation("Read the inactive-enrolment retirement threshold", "Returns the owner-set threshold (0 is off, the default), the excluded static device groups, the revision and the allowed day range. No body, query, Content-Type or Idempotency-Key.", readHeaders(), "", "MDMInactiveRetirementSettingsResponse", nil),
		"put": operation("Set the inactive-enrolment retirement threshold", "Replaces the threshold and exclusions under optimistic concurrency on expectedRevision. Retires nothing. Idempotency-Key is rejected; the revision makes a repeat harmless. A threshold outside the allowed range, an unknown or dynamic group is a 400; a stale revision is a 409.", writeHeaders(false), "MDMInactiveRetirementSettingsRequest", "MDMInactiveRetirementSettingsResponse", map[string]any{"409": "invalid-state"}),
	}
	paths[mdmInactiveRetirementCandidatesPath] = map[string]any{
		"get": operation("List enrolments inactive past the threshold, for review", "Read-only. With the threshold off the list is empty. Excluded enrolments are never listed; enrolments whose exclusion cannot be proven are withheld and counted. No body, query, Content-Type or Idempotency-Key.", readHeaders(), "", "MDMInactiveRetirementCandidates", nil),
	}
	paths[mdmInactiveRetirementRetirementsPath] = map[string]any{
		"post": operation("Retire the reviewed inactive enrolments the administrator confirms", "Re-evaluates every confirmed enrolment at confirm time, then retires each eligible one exactly once through the existing enrolment retirement service (same receipt, tombstones and audit event as a single retirement; no certificate revocation, no data erasure). An enrolment that checked in since, is excluded, already retired, unproven or ineligible is skipped and reported. 409 when the threshold is off. Retirement is irreversible.", writeHeaders(true), "MDMInactiveRetirementConfirmRequest", "MDMInactiveRetirementConfirmResponse", map[string]any{"409": "invalid-state"}),
	}
}
