package httpapi

import (
	"maps"
	"net/http"
	"slices"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func addUbuntuUpdateOpenAPI(document map[string]any, owner *UbuntuUpdateRoutesConfig, agent *AgentUbuntuUpdateRoutesConfig) {
	response := func(summary string, codes ...string) map[string]any {
		responses := map[string]any{}
		for _, code := range codes {
			responses[code] = map[string]any{"description": http.StatusText(statusCodeFromOpenAPIKey(code))}
		}
		return map[string]any{"summary": summary, "responses": responses}
	}
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	optionalText := map[string]any{"type": []string{"string", "null"}}
	id := map[string]any{"type": "string", "format": "uuid"}
	optionalID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	when := map[string]any{"type": "string", "format": "date-time"}
	optionalWhen := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	number := map[string]any{"type": "integer"}
	optionalNumber := map[string]any{"type": []string{"integer", "null"}}
	flag := map[string]any{"type": "boolean"}
	optionalFlag := map[string]any{"type": []string{"boolean", "null"}}
	list := func(item any) map[string]any { return map[string]any{"type": "array", "items": item} }
	record := func(fields map[string]any) map[string]any {
		return closedOpenAPIObject(slices.Sorted(maps.Keys(fields)), fields)
	}

	if owner != nil {
		packageRefSchema := record(map[string]any{
			"name":         text,
			"architecture": text,
		})
		planPackageSchema := record(map[string]any{
			"name":         text,
			"architecture": text,
			"installed":    text,
			"candidate":    text,
			"component":    map[string]any{"type": "string", "enum": []string{protocol.UbuntuSecurityUpdateV1ComponentMain, protocol.UbuntuSecurityUpdateV1ComponentRestricted, protocol.UbuntuSecurityUpdateV1ComponentUniverse, protocol.UbuntuSecurityUpdateV1ComponentMultiverse}},
			"sha256":       text,
			"selection":    map[string]any{"type": "string", "enum": []string{protocol.UbuntuSecurityUpdateV1SelectionRequested, protocol.UbuntuSecurityUpdateV1SelectionLinked}},
		})
		candidateSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"name", "architecture", "installed", "candidate", "component", "sha256", "eligibility", "planStatus", "requiredUpgrades"},
			"properties": map[string]any{
				"name":             text,
				"architecture":     text,
				"installed":        text,
				"candidate":        text,
				"component":        text,
				"sha256":           text,
				"eligibility":      text,
				"planStatus":       text,
				"requiredUpgrades": list(packageRefSchema),
				"blockReason":      optionalText,
			},
		}
		summarySchema := record(map[string]any{
			"runId":                  id,
			"deviceId":               id,
			"deviceName":             text,
			"observationId":          id,
			"state":                  text,
			"closedReason":           optionalText,
			"refusalReason":          optionalText,
			"requestedCount":         number,
			"linkedCount":            number,
			"packageCount":           number,
			"requestedByUserId":      id,
			"requestedByDisplayName": optionalText,
			"viaAgentCredential":     flag,
			"createdAt":              when,
			"expiresAt":              when,
			"deliveredAt":            optionalWhen,
			"finishedAt":             optionalWhen,
			"rebootRequiredBefore":   optionalFlag,
			"rebootRequiredAfter":    optionalFlag,
			"dpkgExitCode":           optionalNumber,
			"canCancel":              flag,
		})
		schemas["UbuntuSecurityUpdateRequestSummary"] = summarySchema
		summaryRef := map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateRequestSummary"}
		nullableSummaryRef := map[string]any{"oneOf": []any{summaryRef, map[string]any{"type": "null"}}}

		assessmentSchema := record(map[string]any{
			"state":          text,
			"observationId":  optionalID,
			"observedAt":     optionalWhen,
			"indexDate":      optionalWhen,
			"indexExpiresAt": optionalWhen,
			"expired":        flag,
			"updates":        list(candidateSchema),
		})
		schemas["UbuntuSecurityUpdateAssessment"] = assessmentSchema
		nullableAssessmentRef := map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateAssessment"}, map[string]any{"type": "null"}}}

		overviewSchema := record(map[string]any{
			"deviceId":       id,
			"deviceName":     text,
			"platform":       text,
			"reported":       flag,
			"runnerVersion":  optionalText,
			"switchState":    optionalText,
			"trustState":     optionalText,
			"keyEpoch":       optionalNumber,
			"keyFingerprint": optionalText,
			"keyEligible":    flag,
			"keyHoldReason":  optionalText,
			"lastRefusal":    optionalText,
			"rebootRequired": optionalFlag,
			"statusAt":       optionalWhen,
			"lastPolledAt":   optionalWhen,
			"assessment":     nullableAssessmentRef,
			"activeRequest":  nullableSummaryRef,
			"recentRequests": list(summaryRef),
		})
		schemas["UbuntuSecurityUpdateDeviceOverview"] = overviewSchema

		previewSchema := record(map[string]any{
			"deviceId":       id,
			"observationId":  id,
			"observedAt":     when,
			"indexDate":      when,
			"indexExpiresAt": when,
			"expiresAt":      when,
			"rebootRequired": optionalFlag,
			"requested":      list(planPackageSchema),
			"linked":         list(planPackageSchema),
			"packages":       list(planPackageSchema),
		})
		schemas["UbuntuSecurityUpdatePlanPreview"] = previewSchema

		packageOutcomeSchema := record(map[string]any{
			"name":              text,
			"architecture":      text,
			"expectedInstalled": text,
			"expectedCandidate": text,
			"observedBefore":    optionalText,
			"observedAfter":     optionalText,
			"status":            text,
		})
		txResultSchema := record(map[string]any{
			"outcome":              text,
			"refusalReason":        optionalText,
			"startedAt":            optionalWhen,
			"finishedAt":           when,
			"rebootRequiredBefore": optionalFlag,
			"rebootRequiredAfter":  optionalFlag,
			"dpkgExitCode":         optionalNumber,
			"packages":             list(packageOutcomeSchema),
			"receivedAt":           when,
		})
		schemas["UbuntuSecurityUpdateTransactionResult"] = txResultSchema
		nullableTxResult := map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateTransactionResult"}, map[string]any{"type": "null"}}}

		inventoryUpdateSchema := record(map[string]any{
			"name":         text,
			"architecture": text,
			"installed":    text,
			"candidate":    text,
			"eligibility":  text,
		})
		latestInventorySchema := record(map[string]any{
			"collectedAt":            optionalWhen,
			"assessmentState":        optionalText,
			"observationId":          optionalID,
			"observedAt":             optionalWhen,
			"indexExpiresAt":         optionalWhen,
			"rebootRequired":         optionalFlag,
			"statusAt":               optionalWhen,
			"pendingPlannedPackages": list(inventoryUpdateSchema),
		})
		schemas["UbuntuSecurityUpdateLatestInventory"] = latestInventorySchema
		nullableInventory := map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateLatestInventory"}, map[string]any{"type": "null"}}}

		detailFields := map[string]any{
			"runId":                  id,
			"deviceId":               id,
			"deviceName":             text,
			"observationId":          id,
			"state":                  text,
			"closedReason":           optionalText,
			"refusalReason":          optionalText,
			"requestedCount":         number,
			"linkedCount":            number,
			"packageCount":           number,
			"requestedByUserId":      id,
			"requestedByDisplayName": optionalText,
			"viaAgentCredential":     flag,
			"createdAt":              when,
			"expiresAt":              when,
			"deliveredAt":            optionalWhen,
			"finishedAt":             optionalWhen,
			"rebootRequiredBefore":   optionalFlag,
			"rebootRequiredAfter":    optionalFlag,
			"dpkgExitCode":           optionalNumber,
			"canCancel":              flag,
			"indexExpiresAt":         when,
			"signingKeyEpoch":        optionalNumber,
			"issuedAt":               optionalWhen,
			"packages":               list(planPackageSchema),
			"transactionResult":      nullableTxResult,
			"latestInventory":        nullableInventory,
		}
		schemas["UbuntuSecurityUpdateRequestDetail"] = record(detailFields)
		detailRef := map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateRequestDetail"}

		createResultSchema := record(map[string]any{
			"request":  detailRef,
			"replayed": flag,
		})
		schemas["UbuntuSecurityUpdateCreateResult"] = createResultSchema

		cursorSchema := record(map[string]any{
			"before":      when,
			"beforeRunId": id,
		})
		nullableCursor := map[string]any{"oneOf": []any{cursorSchema, map[string]any{"type": "null"}}}
		listSchema := record(map[string]any{
			"items":      list(summaryRef),
			"nextCursor": nullableCursor,
		})
		schemas["UbuntuSecurityUpdateRequestList"] = listSchema

		ownerOp := func(summary string, successCodes []string, schema any) map[string]any {
			codes := append(append([]string{}, successCodes...), "400", "401", "403", "404", "409", "503")
			op := response(summary, codes...)
			op["responses"].(map[string]any)["429"] = apiTokenRateLimitResponse()
			if schema != nil {
				for _, code := range successCodes {
					op["responses"].(map[string]any)[code].(map[string]any)["content"] = responseContent("application/json", schema)
				}
			}
			return op
		}
		pathID := func(name string) map[string]any {
			return map[string]any{"in": "path", "name": name, "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
		}
		queryParam := func(name, description string, schema map[string]any) map[string]any {
			return map[string]any{"in": "query", "name": name, "description": description, "schema": schema}
		}

		deviceOverviewOp := ownerOp("Read an Ubuntu host's security update readiness, verified assessment with linked upgrades, active request and recent runs", []string{"200"}, map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateDeviceOverview"})
		deviceOverviewOp["parameters"] = []any{pathID("deviceId")}

		createBodySchema := record(map[string]any{
			"observationId":     id,
			"requestedPackages": map[string]any{"type": "array", "minItems": 1, "maxItems": protocol.UbuntuSecurityUpdateV1MaximumPackagesPerPlan, "items": packageRefSchema},
			"reviewedPackages":  map[string]any{"type": "array", "minItems": 1, "maxItems": protocol.UbuntuSecurityUpdateV1MaximumPackagesPerPlan, "items": planPackageSchema},
		})
		createOp := ownerOp("Queue an authorised Ubuntu 24.04 security update request for an exact reviewed package list", []string{"200", "201"}, map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateCreateResult"})
		createOp["parameters"] = []any{pathID("deviceId"), idempotencyKeyOpenAPIParameter()}
		createOp["requestBody"] = map[string]any{"required": true, "content": responseContent("application/json", createBodySchema)}

		planBodySchema := record(map[string]any{
			"observationId":     id,
			"requestedPackages": map[string]any{"type": "array", "minItems": 1, "maxItems": protocol.UbuntuSecurityUpdateV1MaximumPackagesPerPlan, "items": packageRefSchema},
		})
		planOp := ownerOp("Compute the exact reviewed Ubuntu security update plan, separating requested packages from linked dependency upgrades", []string{"200"}, map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdatePlanPreview"})
		planOp["parameters"] = []any{pathID("deviceId")}
		planOp["requestBody"] = map[string]any{"required": true, "content": responseContent("application/json", planBodySchema)}

		listOp := ownerOp("List authorised Ubuntu security update requests within the caller's device scope", []string{"200"}, map[string]any{"$ref": "#/components/schemas/UbuntuSecurityUpdateRequestList"})
		listOp["parameters"] = []any{
			queryParam("deviceId", "Filter to one device ID", id),
			queryParam("state", "Filter to one closed request lifecycle state", text),
			queryParam("limit", "Maximum rows in this page", map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 50}),
			queryParam("before", "Created timestamp of the previous page's last row; requires beforeRunId", when),
			queryParam("beforeRunId", "Run ID of the previous page's last row; requires before", id),
		}

		detailOp := ownerOp("Read one Ubuntu security update request, showing its APT transaction outcome separately from latest host inventory", []string{"200"}, detailRef)
		detailOp["parameters"] = []any{pathID("runId")}

		cancelOp := ownerOp("Cancel a queued Ubuntu security update request before delivery to the host", []string{"200"}, detailRef)
		cancelOp["parameters"] = []any{pathID("runId")}
		cancelOp["requestBody"] = map[string]any{"required": true, "content": responseContent("application/json", map[string]any{"type": "object", "additionalProperties": false})}

		paths := map[string]any{
			ubuntuUpdatesDevicePath:     map[string]any{"get": deviceOverviewOp, "post": createOp},
			ubuntuUpdatesDevicePlanPath: map[string]any{"post": planOp},
			ubuntuUpdatesListPath:       map[string]any{"get": listOp},
			ubuntuUpdatesDetailPath:     map[string]any{"get": detailOp},
			ubuntuUpdatesCancelPath:     map[string]any{"post": cancelOp},
		}
		addBrowserSessionPaths(document, paths)
	}

	if agent != nil {
		paths := document["paths"].(map[string]any)
		deviceSecurity := []any{map[string]any{"DeviceSessionBearer": []string{}}}

		envelopeSchema := record(map[string]any{
			"schemaVersion": map[string]any{"type": "integer", "const": 1},
			"payload":       text,
			"signature":     text,
		})
		receiptSchema := record(map[string]any{
			"runId":  id,
			"status": map[string]any{"type": "string", "enum": []string{"committed", "replayed"}},
		})

		statusOp := response("Report Ubuntu security update runner readiness, local switch state and verified noble-security assessment", "204", "400", "401", "409", "422", "503")
		statusOp["security"] = deviceSecurity
		statusOp["requestBody"] = map[string]any{"required": true, "content": responseContent("application/json", map[string]any{"type": "object"})}

		workOp := response("Poll for one signed Ubuntu 24.04 security update envelope for the authenticated Linux device", "200", "204", "400", "401", "409", "422", "503")
		workOp["security"] = deviceSecurity
		workOp["responses"].(map[string]any)["200"].(map[string]any)["content"] = responseContent("application/json", envelopeSchema)

		resultsOp := response("Record idempotent APT execution evidence matched to a persisted signed Ubuntu security update request", "200", "400", "401", "409", "422", "503")
		resultsOp["security"] = deviceSecurity
		resultsOp["requestBody"] = map[string]any{"required": true, "content": responseContent("application/json", map[string]any{"type": "object"})}
		resultsOp["responses"].(map[string]any)["200"].(map[string]any)["content"] = responseContent("application/json", receiptSchema)

		paths[agentUbuntuUpdatesStatusPath] = map[string]any{"put": statusOp}
		paths[agentUbuntuUpdatesWorkPath] = map[string]any{"get": workOp}
		paths[agentUbuntuUpdatesResultsPath] = map[string]any{"post": resultsOp}
	}
}
