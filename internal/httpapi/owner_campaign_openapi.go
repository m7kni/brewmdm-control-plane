package httpapi

import (
	operationcampaign "github.com/m7kni/brewmdm-control-plane/internal/campaign"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func addOwnerCampaignOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	nonNegativeInteger := map[string]any{"type": "integer", "minimum": 0}
	positive := map[string]any{"type": "integer", "minimum": 1}
	packageKind := map[string]any{"type": "string", "enum": []string{"formula", "cask"}}
	commandKind := map[string]any{"type": "string", "enum": []string{"homebrew-install", "homebrew-upgrade", "homebrew-uninstall"}}
	state := map[string]any{"type": "string", "enum": []string{"active", "awaiting-promotion", "halted", "completed", "cancelled"}}
	packageReference := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": packageKind, "identity": map[string]any{"type": "string"}})
	command := closedOpenAPIObject([]string{"kind", "target"}, map[string]any{"kind": commandKind, "target": packageReference})
	createdCommand := closedOpenAPIObject([]string{"kind", "target"}, map[string]any{"kind": commandKind, "target": packageReference, "caskUpgradePolicy": map[string]any{"type": "string", "enum": []string{"skip-self-updating", "include-self-updating"}}})
	groupSelector := closedOpenAPIObject([]string{"groupId", "revision"}, map[string]any{"groupId": uuid, "revision": positive})
	groupProvenance := closedOpenAPIObject([]string{"groupId", "revision", "name", "membershipDigest"}, map[string]any{
		"groupId": uuid, "revision": positive, "name": map[string]any{"type": "string"}, "membershipDigest": map[string]any{"type": "string"}, "skippedTargets": skippedTargetsSchema(),
	})
	stage := closedOpenAPIObject([]string{"number", "cumulativeBasisPoints", "startTarget", "endTarget"}, map[string]any{
		"number": positive, "cumulativeBasisPoints": map[string]any{"type": "integer", "minimum": 1, "maximum": protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
		"startTarget": nonNegativeInteger, "endTarget": positive,
	})
	target := closedOpenAPIObject([]string{"endpointId", "ordinal", "stageNumber"}, map[string]any{"endpointId": uuid, "ordinal": nonNegativeInteger, "stageNumber": positive})
	countNames := []string{"queued", "offered", "acknowledged", "running", "succeeded", "failed", "cancelled", "expired", "targetAuthorityRevoked"}
	targetCounts := func(names []string) map[string]any {
		properties := map[string]any{}
		for _, name := range names {
			properties[name] = nonNegativeInteger
		}
		return closedOpenAPIObject(names, properties)
	}
	child := closedOpenAPIObject([]string{"stageNumber", "batchNumber", "operationId", "state", "targetCounts"}, map[string]any{
		"stageNumber": positive, "batchNumber": positive, "operationId": uuid,
		"state":        map[string]any{"type": "string", "enum": []string{"active", "cancelled", "terminal"}},
		"targetCounts": targetCounts(countNames),
	})
	counts := targetCounts(append([]string{"pending"}, countNames...))
	detailProperties := map[string]any{
		"schemaVersion": map[string]any{"const": protocol.OperationCampaignV1FormatVersion}, "campaignId": uuid, "state": state,
		"operation": createdCommand, "currentStage": positive,
		"stages":   map[string]any{"type": "array", "minItems": 1, "maxItems": protocol.OperationCampaignV1MaximumStages, "items": stage},
		"targets":  map[string]any{"type": "array", "minItems": 0, "maxItems": operationcampaign.MaximumTargets(), "items": target},
		"children": map[string]any{"type": "array", "items": child}, "targetCounts": counts,
		"targetGroup": groupProvenance, "createdAt": nonNegativeInteger, "updatedAt": nonNegativeInteger,
		"leftOut": leftOutOpenAPI(),
	}
	detailRequired := []string{"schemaVersion", "campaignId", "state", "operation", "currentStage", "stages", "targets", "children", "targetCounts", "createdAt", "updatedAt"}
	schemas["OwnerOperationCampaignV1"] = closedOpenAPIObject(detailRequired, detailProperties)
	schemas["OwnerOperationCampaignEnvelopeV1"] = closedOpenAPIObject([]string{"campaign"}, map[string]any{"campaign": ref("OwnerOperationCampaignV1")})
	commonCreate := map[string]any{
		"schemaVersion": map[string]any{"const": protocol.OperationCampaignV1FormatVersion}, "operation": command,
		"cumulativeStageBasisPoints": map[string]any{"type": "array", "minItems": 1, "maxItems": protocol.OperationCampaignV1MaximumStages, "items": map[string]any{"type": "integer", "minimum": 1, "maximum": protocol.OperationCampaignV1StagedRatioBasisPointsDenominator}},
	}
	endpointCreate := cloneOpenAPIProperties(commonCreate)
	endpointCreate["targetEndpointIds"] = map[string]any{"type": "array", "minItems": 1, "maxItems": operationcampaign.MaximumTargets(), "uniqueItems": true, "items": uuid}
	groupCreate := cloneOpenAPIProperties(commonCreate)
	groupCreate["targetGroup"] = groupSelector
	schemas["OwnerOperationCampaignCreateWithEndpointIdsV1"] = closedOpenAPIObject([]string{"schemaVersion", "operation", "targetEndpointIds", "cumulativeStageBasisPoints"}, endpointCreate)
	schemas["OwnerOperationCampaignCreateWithGroupV1"] = closedOpenAPIObject([]string{"schemaVersion", "operation", "targetGroup", "cumulativeStageBasisPoints"}, groupCreate)
	schemas["OwnerOperationCampaignCreateV1"] = map[string]any{"oneOf": []any{ref("OwnerOperationCampaignCreateWithEndpointIdsV1"), ref("OwnerOperationCampaignCreateWithGroupV1")}}
	schemas["OwnerOperationCampaignMutationV1"] = closedOpenAPIObject([]string{}, map[string]any{})

	idempotency := map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 128}}
	create := waveSixBrowserOperation("Create a staged operation campaign over one frozen endpoint snapshot", ref("OwnerOperationCampaignCreateV1"), ref("OwnerOperationCampaignEnvelopeV1"), "201")
	create["description"] = installTapAuthorityDescription
	create["parameters"] = []map[string]any{idempotency}
	addOpenAPIErrorSchemas(create, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	summary := closedOpenAPIObject([]string{"campaignId", "state", "operation", "currentStage", "stageCount", "createdAt"}, map[string]any{
		"campaignId": uuid, "state": state, "operation": createdCommand, "currentStage": positive, "stageCount": positive, "createdAt": nonNegativeInteger,
	})
	schemas["OwnerOperationCampaignListV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items": map[string]any{"type": "array", "items": summary}, "nextCursor": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
	})
	list := waveSixBrowserOperation("List operation campaigns, newest first", nil, ref("OwnerOperationCampaignListV1"), "200")
	list["parameters"] = []map[string]any{{"name": "cursor", "in": "query", "schema": uuid}}
	delete(list["responses"].(map[string]any), "409")
	addOpenAPIErrorSchemas(list, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths["/api/v1/operation-campaigns"] = map[string]any{"get": list, "post": create}

	campaignID := map[string]any{"name": "campaignId", "in": "path", "required": true, "schema": uuid}
	read := waveSixBrowserOperation("Read one exact operation campaign", nil, ref("OwnerOperationCampaignEnvelopeV1"), "200")
	read["description"] = "Each entry in children gives the stage and batch numbers, operationId, operation state and targetCounts. Check targetCounts.failed even while a batch is active. Targets waiting for a later stage count towards pending on the campaign only."
	read["parameters"] = []map[string]any{campaignID}
	readResponses := read["responses"].(map[string]any)
	delete(readResponses, "409")
	readResponses["404"] = map[string]any{"description": "Not found"}
	addOpenAPIErrorSchemas(read, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
	paths["/api/v1/operation-campaigns/{campaignId}"] = map[string]any{"get": read}
	for _, action := range []string{"promote", "cancel"} {
		mutation := waveSixBrowserOperation(action+" one operation campaign", ref("OwnerOperationCampaignMutationV1"), ref("OwnerOperationCampaignEnvelopeV1"), "200")
		mutation["parameters"] = []map[string]any{campaignID, idempotency}
		mutation["responses"].(map[string]any)["404"] = map[string]any{"description": "Not found"}
		addOpenAPIErrorSchemas(mutation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
		paths["/api/v1/operation-campaigns/{campaignId}/"+action] = map[string]any{"post": mutation}
	}
	addBrowserSessionPaths(document, paths)
}
