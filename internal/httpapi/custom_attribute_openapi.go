package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func addCustomAttributeOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	id := map[string]any{"type": "string", "format": "uuid"}
	valueType := map[string]any{"type": "string", "enum": []string{"string", "integer", "boolean", "date-time"}}
	subjectKind := map[string]any{"type": "string", "enum": []string{"endpoint", "enrolment"}, "description": "An active agent endpoint or an MDM-only device-channel enrolment. A paired device is addressed by its endpoint ID."}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	required := []string{"definitionId", "name", "valueType"}
	name := map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.CustomAttributesV1DefinitionNameUtf8Bytes}
	definition := closedOpenAPIObject(required, map[string]any{"definitionId": id, "name": name, "valueType": valueType})
	// scriptLimits is the only source of their bounds.
	scriptLimits, scriptLimitsErr := customattribute.ScriptLimitsV1()
	if scriptLimitsErr != nil {
		panic("custom attribute script limits are invalid: " + scriptLimitsErr.Error())
	}
	script := closedOpenAPIObject([]string{"interpreter", "body"}, map[string]any{
		"runAs":           map[string]any{"type": "string", "enum": []string{protocol.ScriptWorkV1RunAsRoot, protocol.ScriptWorkV1RunAsSignedInUser}, "description": "Who the script runs as. A script for signed-in-user waits until someone is signed in, and that person cannot change it but can stop it or alter its output, so its value is not proof. Without runAs the script is stored and no Mac runs it. A change publishes the next revision."},
		"interpreter":     map[string]any{"type": "string", "enum": scriptLimits.Interpreters},
		"body":            map[string]any{"type": "string", "minLength": 1, "maxLength": scriptLimits.BodyMaximumBytes, "description": "Script body. Publishing issues it to every Mac whose agent can run scripts. At most this many UTF-8 bytes."},
		"intervalSeconds": map[string]any{"type": "integer", "minimum": scriptLimits.IntervalMinimumSeconds, "maximum": scriptLimits.IntervalMaximumSeconds, "description": "Stored interval in seconds. Omitted or zero on input means the default, which follows the customAttributes.scriptIntervalSeconds setting. Any other interval is the script's own."},
		"revision":        map[string]any{"type": "integer", "minimum": 1, "readOnly": true, "description": "The current script revision. Any change to the script publishes the next revision."},
	})
	ownerDefinition := closedOpenAPIObject(required, map[string]any{"definitionId": id, "name": name, "valueType": valueType, "readOnly": map[string]any{"type": "boolean", "readOnly": true, "description": "Changing this definition or its values requires fleet-wide access."}, "adminSet": map[string]any{"type": "boolean", "default": false, "description": "An admin sets the value. An admin-set definition carries no script."}, "script": script})
	definitionArray := func(item map[string]any) map[string]any {
		return map[string]any{"type": "array", "maxItems": protocol.CustomAttributesV1MaximumDefinitions, "items": item}
	}
	definitionSet := func(item map[string]any) map[string]any {
		return closedOpenAPIObject([]string{"revision", "issuedAt", "definitions"}, map[string]any{"revision": map[string]any{"type": "integer", "minimum": 0}, "issuedAt": timestamp, "definitions": definitionArray(item)})
	}
	definitions := definitionSet(ownerDefinition)
	value := closedOpenAPIObject([]string{"deviceId", "definitionId", "valueType", "value", "collectedAt", "source", "stale"}, map[string]any{
		"deviceId": id, "definitionId": id, "valueType": valueType, "value": map[string]any{}, "collectedAt": timestamp,
		"source":         map[string]any{"type": "string", "enum": []string{"agent", "script"}},
		"stale":          map[string]any{"type": "boolean", "description": "True when the latest valid agent report does not confirm this value, or when the stored script observation is stale."},
		"scriptRevision": map[string]any{"type": "integer", "minimum": 1},
		"lastAttemptAt":  timestamp,
		"lastError":      map[string]any{"type": "string", "enum": customattribute.ScriptFailures()},
	})
	reportValues := map[string]any{"type": "array", "maxItems": protocol.CustomAttributesV1MaximumValues,
		"items": closedOpenAPIObject([]string{"definitionId", "valueType", "value"}, map[string]any{"definitionId": id, "valueType": valueType, "value": map[string]any{}}),
	}
	valuesRecord := closedOpenAPIObject([]string{"hashRevision", "collectedAt", "values"}, map[string]any{
		"hashRevision": map[string]any{"const": "brewmdm.custom-attribute-values/v1"}, "collectedAt": timestamp, "values": reportValues,
	})
	schemas["CustomAttributeDefinitionV1"], schemas["CustomAttributeDefinitionsV1"], schemas["CustomAttributeValueV1"] = ownerDefinition, definitions, value
	schemas["CustomAttributeScriptV1"] = script
	browserSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	agentSecurity := []map[string]any{{"DeviceSessionBearer": []string{}}}
	csrf := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	response := func(description string, schema map[string]any) map[string]any {
		result := map[string]any{"description": description}
		if schema != nil {
			result["content"] = content(schema)
		}
		return result
	}
	request := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": content(schema)}
	}
	errors := func(result map[string]any) map[string]any {
		result["400"], result["401"], result["503"] = response("Bad Request", nil), response("Unauthorized", nil), response("Service Unavailable", nil)
		return result
	}
	list := closedOpenAPIObject([]string{"definitions", "values"}, map[string]any{"definitions": definitions, "values": map[string]any{"type": "array", "items": value}, "skippedTargets": skippedTargetsSchema()})
	publish := closedOpenAPIObject([]string{"expectedRevision", "definitions"}, map[string]any{
		"expectedRevision": map[string]any{"type": "integer", "minimum": 0, "description": "The revision of the set this replacement was built from; a publish built from an older revision is refused with 409 and writes nothing."},
		"definitions":      definitionArray(ownerDefinition),
	})
	change := closedOpenAPIObject([]string{"subjectKind", "deviceId", "definitionId", "value"}, map[string]any{
		"subjectKind": subjectKind, "deviceId": id, "definitionId": id,
		"value": map[string]any{"description": "A value of the published definition's type. Null clears the value."},
	})
	deviceFilter := map[string]any{
		"name": "deviceId", "in": "query", "required": false, "schema": id,
		"description": "One canonical lower-case, non-zero endpoint UUID. Limits observations to that endpoint and omits scripts from definition metadata. A device-group scoped caller may read only permitted devices; omit for the fleet-wide list. Empty, repeated or unknown parameters are rejected.",
	}
	paths["/api/v1/custom-attributes"] = map[string]any{
		"get": map[string]any{"summary": "List custom attribute definitions and agent or script observations", "security": browserSecurity, "parameters": []map[string]any{csrf[0], deviceFilter},
			"responses": errors(map[string]any{"200": response("Custom attributes", list), "403": response("Forbidden", nil), "404": response("Device not found", nil)})},
		"post": map[string]any{"summary": "Publish a custom attribute definition revision", "security": browserSecurity, "parameters": csrf, "requestBody": request(publish),
			"responses": errors(map[string]any{"201": response("Created", definitions), "403": response("Forbidden", nil), "409": response("Conflict: the definitions changed since expectedRevision", nil)})},
	}
	paths["/api/v1/custom-attributes/values"] = map[string]any{
		"put": map[string]any{"summary": "Set or clear a device's admin-set custom attribute", "security": browserSecurity, "parameters": csrf, "requestBody": request(change),
			"responses": errors(map[string]any{"204": response("Recorded", nil), "403": response("Forbidden", nil)})},
	}
	paths["/api/v1/custom-attributes/values/import"] = map[string]any{
		"post": map[string]any{"summary": "Import admin-set custom attribute values from CSV", "security": browserSecurity, "parameters": csrf,
			"requestBody": request(closedOpenAPIObject([]string{"csv"}, map[string]any{"csv": map[string]any{
				"type": "string", "description": "CSV with columns subjectKind,deviceId,definitionId,operation,value. Use exact UUIDs. A set row supplies a value of the definition's type; a clear row leaves value empty. Duplicate targets and invalid rows reject the whole import.",
			}})),
			"responses": errors(map[string]any{"204": response("Recorded", nil), "403": response("Forbidden", nil)})},
	}
	document["paths"].(map[string]any)["/api/v1/agent/custom-attributes"] = map[string]any{
		"get": map[string]any{"summary": "Fetch agent custom attribute definitions", "security": agentSecurity,
			"responses": errors(map[string]any{"200": response("Definitions", definitionSet(definition))})},
		"post": map[string]any{"summary": "Report inert custom attribute values", "security": agentSecurity, "requestBody": request(valuesRecord),
			"responses": errors(map[string]any{"200": response("Recorded", nil)})},
	}
	addBrowserSessionPaths(document, paths)
}
