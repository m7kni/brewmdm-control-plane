package httpapi

func waveFourOperation(description string, success map[string]any, errors ...string) map[string]any {
	responses := map[string]any{}
	for status, schema := range success {
		responses[status] = map[string]any{
			"description": "Success", "headers": noStoreOpenAPIHeader(),
			"content": map[string]any{"application/json": map[string]any{"schema": schema}},
		}
	}
	for _, status := range errors {
		responses[status] = map[string]any{"description": "Closed failure", "headers": noStoreOpenAPIHeader()}
	}
	responses["405"] = map[string]any{"description": "Method not allowed", "headers": noStoreOpenAPIHeader()}
	return map[string]any{"description": description, "responses": responses}
}

func noStoreOpenAPIHeader() map[string]any {
	return map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
}

func jsonRequest(schema map[string]any) map[string]any {
	return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
}

func idempotencyKeyOpenAPIParameter() map[string]any {
	return map[string]any{
		"name": "Idempotency-Key", "in": "header", "required": true,
		"schema": map[string]any{"type": "string"},
	}
}

func addBrowserCookieOpenAPISecurity(securitySchemes map[string]any) {
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
}

func addQuotaOpenAPI(document, paths map[string]any) {
	_, schemas := openAPIComponents(document)
	schemas["AdmissionQuotaStatusV1"] = closedOpenAPIObject([]string{"surface", "state", "retryAt"}, map[string]any{
		"surface": map[string]any{"type": "string", "enum": []string{"oidc-authorization"}},
		"state":   map[string]any{"type": "string", "enum": []string{"available", "cooldown", "limited", "unavailable"}},
		"retryAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
	})
	view := closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/AdmissionQuotaStatusV1"}}})
	get := waveFourOperation("Read the closed non-numeric admission status projection", map[string]any{"200": view}, "400", "401", "403", "405", "503")
	describeOIDCBrowserRequest(get, false)
	paths["/api/v1/admission/quotas"] = map[string]any{"get": get}
}

func addRetentionOpenAPI(document, paths map[string]any) {
	_, schemas := openAPIComponents(document)
	positiveInteger := map[string]any{"type": "integer", "minimum": 1}
	policyProperties := map[string]any{
		"rawEvidenceRetentionDays": positiveInteger, "historyRetentionDays": map[string]any{"type": "integer", "minimum": 0},
		"maintenanceCadenceSeconds": positiveInteger, "maintenanceBatchSize": positiveInteger, "revision": positiveInteger,
	}
	policy := closedOpenAPIObject([]string{"rawEvidenceRetentionDays", "historyRetentionDays", "maintenanceCadenceSeconds", "maintenanceBatchSize", "revision"}, policyProperties)
	schemas["RetentionRuntimePolicyV1"] = policy
	schemas["RetentionRuntimePolicyViewV1"] = closedOpenAPIObject([]string{"policy"}, map[string]any{"policy": map[string]any{"$ref": "#/components/schemas/RetentionRuntimePolicyV1"}})
	mutation := closedOpenAPIObject([]string{"expectedRevision", "rawEvidenceRetentionDays", "historyRetentionDays", "maintenanceCadenceSeconds", "maintenanceBatchSize"}, map[string]any{
		"expectedRevision": positiveInteger, "rawEvidenceRetentionDays": positiveInteger, "historyRetentionDays": map[string]any{"type": "integer", "minimum": 0},
		"maintenanceCadenceSeconds": positiveInteger, "maintenanceBatchSize": positiveInteger,
	})
	result := closedOpenAPIObject([]string{"status", "policy"}, map[string]any{
		"status": map[string]any{"type": "string", "enum": []string{"updated", "replayed"}},
		"policy": map[string]any{"$ref": "#/components/schemas/RetentionRuntimePolicyV1"},
	})
	get := waveFourOperation("Read the revisioned retention and maintenance policy", map[string]any{"200": map[string]any{"$ref": "#/components/schemas/RetentionRuntimePolicyViewV1"}}, "400", "401", "403", "503")
	update := waveFourOperation("Update the retention and maintenance policy with Owner or Admin authority", map[string]any{"200": result}, "400", "401", "403", "409", "503")
	update["requestBody"] = jsonRequest(mutation)
	describeOIDCBrowserRequest(get, false)
	describeOIDCBrowserRequest(update, true)
	update["parameters"] = append(update["parameters"].([]map[string]any), idempotencyKeyOpenAPIParameter())
	paths["/api/v1/retention/policy"] = map[string]any{"get": get, "post": update}
}

func addMaintenanceHealthOpenAPI(document map[string]any) {
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	dateTimeOrNull := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	schemas["MaintenanceHealthDomainV1"] = closedOpenAPIObject(
		[]string{"domain", "receiptState", "lastCompletedAt", "cursorState", "leaseState", "dueState", "lastErrorClass", "lastErrorAt", "backlogState"},
		map[string]any{
			"domain":          map[string]any{"type": "string", "enum": []string{"external_device_metadata", "quota", "retention", "transient", "ade_device_sync"}},
			"receiptState":    map[string]any{"type": "string", "enum": []string{"absent", "recorded"}},
			"lastCompletedAt": dateTimeOrNull,
			"cursorState":     map[string]any{"type": "string", "enum": []string{"uninitialized", "scheduled", "run-attached"}},
			"leaseState":      map[string]any{"type": "string", "enum": []string{"none", "active", "expired"}},
			"dueState":        map[string]any{"type": "string", "enum": []string{"unknown", "not-configured", "scheduled", "due", "overdue"}},
			"lastErrorClass":  map[string]any{"type": "string", "enum": []string{"none", "task-failed", "run-interrupted", "lease-renewal-failed", "schedule-invalid", "storage-unavailable"}},
			"lastErrorAt":     dateTimeOrNull,
			"backlogState":    map[string]any{"type": "string", "enum": []string{"unknown", "not-indicated", "possible"}},
		},
	)
	schemas["MaintenanceHealthViewV1"] = closedOpenAPIObject([]string{"domains"}, map[string]any{
		"domains": map[string]any{
			// The ADE domain trails the fixed four only while the scheduler is enabled
			// and an ADE server is configured.
			"type": "array", "minItems": 4, "maxItems": 5, "items": false,
			"prefixItems": []map[string]any{
				maintenanceHealthDomainOpenAPIItem("external_device_metadata"),
				maintenanceHealthDomainOpenAPIItem("quota"),
				maintenanceHealthDomainOpenAPIItem("retention"),
				maintenanceHealthDomainOpenAPIItem("transient"),
				maintenanceHealthDomainOpenAPIItem("ade_device_sync"),
			},
		},
	})
	operation := waveFourOperation("Read the closed secret-free maintenance health projection", map[string]any{
		"200": map[string]any{"$ref": "#/components/schemas/MaintenanceHealthViewV1"},
	}, "400", "401", "403", "503")
	operation["parameters"] = []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"},
		{"name": "Origin", "in": "header", "required": false, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "When present, must exactly equal the configured canonical origin"},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	operation["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	addOpenAPIErrorSchemas(operation, map[string]string{
		"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable",
	})
	document["paths"].(map[string]any)["/api/v1/maintenance/health"] = map[string]any{"get": operation}
}

func maintenanceHealthDomainOpenAPIItem(domain string) map[string]any {
	return map[string]any{"allOf": []map[string]any{
		{"$ref": "#/components/schemas/MaintenanceHealthDomainV1"},
		{"type": "object", "required": []string{"domain"}, "properties": map[string]any{"domain": map[string]any{"const": domain}}},
	}}
}

func describeOIDCBrowserRequest(operation map[string]any, requireOrigin bool) {
	origin := "When present, must exactly equal the configured canonical origin"
	if requireOrigin {
		origin = "Must exactly equal the configured canonical origin"
	}
	operation["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	operation["parameters"] = []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"},
		{"name": "Origin", "in": "header", "required": requireOrigin, "schema": map[string]any{"type": "string", "format": "uri"}, "description": origin},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
}

// addOIDCAdmissionOpenAPI describes the revisioned admission policy, not the
// OIDC trust binding. Only the separately mounted admission policy is editable.
func addOIDCAdmissionOpenAPI(document map[string]any, oidcOnly bool) {
	paths := document["paths"].(map[string]any)
	boolean := map[string]any{"type": "boolean"}
	revision := map[string]any{"type": "integer", "minimum": 1}
	policy := closedOpenAPIObject([]string{"jitEnabled", "revision"}, map[string]any{
		"jitEnabled": boolean, "revision": revision,
	})
	proof := "The signed-in Owner or Admin needs a current step-up."
	if oidcOnly {
		proof = "The signed-in Owner or Admin must recently confirm with the identity provider."
	}
	// The route-walk overlay adds the bearer alternative when it is mounted
	// and marks required browser headers as conditional on that browser mode.
	get := waveFourOperation("Read the current just-in-time admission policy and its revision (access.read required). Send no query, body, Content-Type or Content-Encoding. When the delegated agent credential is listed as an alternative, use it without cookies, X-CSRF-Token, Origin or Fetch Metadata headers.", map[string]any{"200": policy}, "400", "401", "403", "503")
	describeOIDCBrowserRequest(get, false)
	put := waveFourOperation("Replace the just-in-time admission policy at the expected revision. "+proof+" Enabling admission requires confirming that the provider already restricts application assignment.", map[string]any{"200": policy}, "400", "401", "403", "409", "503")
	describeOIDCBrowserRequest(put, true)
	put["requestBody"] = jsonRequest(closedOpenAPIObject([]string{"jitEnabled", "expectedRevision", "providerAssignmentRestricted"}, map[string]any{
		"jitEnabled": boolean, "expectedRevision": revision, "providerAssignmentRestricted": boolean,
	}))
	put["responses"].(map[string]any)["403"] = map[string]any{"description": "Forbidden; step-up-required when only the step-up window has closed", "headers": noStoreOpenAPIHeader()}
	put["responses"].(map[string]any)["409"] = map[string]any{"description": "The expected revision is stale; nothing was changed", "headers": noStoreOpenAPIHeader()}
	paths["/api/v1/oidc/admission"] = map[string]any{"get": get, "put": put}
}

func addOIDCOpenAPI(document, paths map[string]any) {
	security, _ := openAPIComponents(document)
	addBrowserCookieOpenAPISecurity(security)
	connection := closedOpenAPIObject([]string{"issuer", "clientId", "redirectUri", "jitEnabled", "revision", "secretReferenceConfigured"}, map[string]any{
		"issuer": map[string]any{"type": "string"}, "clientId": map[string]any{"type": "string"}, "redirectUri": map[string]any{"type": "string", "format": "uri"},
		"jitEnabled": map[string]any{"type": "boolean"}, "revision": map[string]any{"type": "integer", "minimum": 1}, "secretReferenceConfigured": map[string]any{"const": true},
	})
	connectionView := closedOpenAPIObject([]string{"connection"}, map[string]any{"connection": map[string]any{"oneOf": []map[string]any{connection, {"type": "null"}}}})
	get := waveFourOperation("Read the active secret-safe OIDC connection", map[string]any{"200": connectionView}, "400", "401", "403", "503")
	describeOIDCBrowserRequest(get, false)
	redirect := func(description string, errors ...string) map[string]any {
		responses := map[string]any{
			"303": map[string]any{"description": "Browser redirect", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}, "Location": map[string]any{"schema": map[string]any{"type": "string"}}}},
			"405": map[string]any{"description": "Method not allowed", "headers": noStoreOpenAPIHeader()},
		}
		for _, status := range errors {
			responses[status] = map[string]any{"description": "Closed failure", "headers": noStoreOpenAPIHeader()}
		}
		return map[string]any{"description": description, "responses": responses}
	}
	paths["/api/v1/oidc/connection"] = map[string]any{"get": get}
	paths["/api/v1/auth/oidc/start"] = map[string]any{"get": redirect("Begin OIDC authorization with PKCE, state and nonce", "400", "429", "503")}
	paths["/api/v1/auth/oidc/callback"] = map[string]any{"get": redirect("Complete OIDC sign-in or confirm the existing session for an in-place step-up", "400", "401")}
	attemptRef := map[string]any{"type": "string", "format": "uuid", "description": "Opaque attempt reference, usable for cancellation only with the originating session and its CSRF credential"}
	stepUp := waveFourOperation("Start in-place confirmation with the identity provider for a signed-in SSO session. The browser opens the authorization URL in a separate window; the callback confirms the existing session rather than minting another.", map[string]any{"200": closedOpenAPIObject([]string{"authorizationUrl", "attemptRef"}, map[string]any{
		"authorizationUrl": map[string]any{"type": "string", "format": "uri"},
		"attemptRef":       attemptRef,
	})}, "400", "401", "403", "429", "503")
	describeOIDCBrowserRequest(stepUp, true)
	stepUp["requestBody"] = jsonRequest(closedOpenAPIObject([]string{}, map[string]any{
		"returnNonce": map[string]any{"type": "string", "description": "Optional per-attempt nonce used by the console to match the returned confirmation"},
	}))
	paths["/api/v1/session/step-up/identity-provider/start"] = map[string]any{"post": stepUp}
	cancel := waveFourOperation("Cancel this session's identity-provider confirmation attempt. Existing elevated access is unchanged and a completed confirmation is not undone. A failure is not confirmation that cancellation succeeded.", map[string]any{"200": closedOpenAPIObject([]string{"outcome"}, map[string]any{
		"outcome": map[string]any{"type": "string", "enum": []string{"cancelled", "already-settled"}},
	})}, "400", "401", "403", "404", "503")
	describeOIDCBrowserRequest(cancel, true)
	cancel["requestBody"] = jsonRequest(closedOpenAPIObject([]string{"attemptRef"}, map[string]any{"attemptRef": attemptRef}))
	paths["/api/v1/session/step-up/identity-provider/cancel"] = map[string]any{"post": cancel}
}
