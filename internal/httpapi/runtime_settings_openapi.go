package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"

// addRuntimeSettingsOpenAPI documents Settings > Features: the persisted
// runtime settings and the capability list the process composed.
func addRuntimeSettingsOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	_, schemas := openAPIComponents(document)
	value := map[string]any{"description": "The setting's value in the shape its kind names: a boolean, an integer, a string, or an array of distinct strings.",
		"oneOf": []map[string]any{{"type": "boolean"}, {"type": "integer"}, {"type": "string"}, {"type": "array", "items": map[string]any{"type": "string"}}}}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	nullableInteger := map[string]any{"type": []string{"integer", "null"}}
	schemas["RuntimeSettingV1"] = closedOpenAPIObject([]string{"key", "group", "groupLabel", "label", "description", "effect", "scope", "applies", "kind", "unit", "minimum", "maximum", "maxItems", "maxLength", "atMostSetting", "atLeastSetting", "default", "value", "isDefault", "followsDefault", "savedValueIgnored", "revision", "updatedAt", "updatedBy"}, map[string]any{
		"ownership":           map[string]any{"allOf": []any{codeOwnershipMetadataSchema()}, "description": "Present once an apply from the configuration repository has set this value. While code-owned, console writes are refused."},
		"ownershipResourceId": map[string]any{"type": "string", "format": "uuid"},
		"key":                 map[string]any{"type": "string", "maxLength": 96, "pattern": "^[a-z][a-zA-Z0-9]*(\\.[a-z][a-zA-Z0-9]*){1,4}$"},
		"group":               map[string]any{"type": "string"},
		"groupLabel":          map[string]any{"type": "string"},
		"label":               map[string]any{"type": "string"},
		"description":         map[string]any{"type": "string"},
		"effect":              map[string]any{"type": []string{"string", "null"}, "description": "What changing the setting affects outside the feature itself; null when nothing else is affected."},
		"scope":               map[string]any{"type": []string{"string", "null"}, "description": "Who or what the value covers."},
		"applies":             map[string]any{"type": []string{"string", "null"}, "description": "When a saved change takes effect."},
		"kind":                map[string]any{"type": "string", "enum": []string{"boolean", "integer", "text", "text-list"}},
		"unit":                map[string]any{"type": []string{"string", "null"}, "enum": []any{"seconds", nil}},
		"minimum":             nullableInteger,
		"maximum":             nullableInteger,
		"maxItems":            nullableInteger,
		"maxLength":           nullableInteger,
		"strictOrder":         map[string]any{"type": "boolean", "description": "When true, the value must differ from the setting named by atMostSetting or atLeastSetting."},
		"atMostSetting":       map[string]any{"type": []string{"string", "null"}, "description": "The key of the setting this one's value may not exceed; null when there is none."},
		"atLeastSetting":      map[string]any{"type": []string{"string", "null"}, "description": "The key of the setting this one's value may not fall below; null when there is none."},
		"default":             value,
		"value":               value,
		"isDefault":           map[string]any{"type": "boolean", "description": "The effective value equals the product default. An explicit value that equals it today is still isDefault."},
		"followsDefault":      map[string]any{"type": "boolean", "description": "True while nothing is saved or after a reset: a later release's new default reaches the setting. False for an explicit choice, even one equal to the default."},
		"savedValueIgnored":   map[string]any{"type": "boolean", "description": "True when an explicit value is saved but is not in force, because this release does not accept it or it is out of order with the setting it is ordered with. value then shows the product default. For mdm.push.signingEndpoint, signing stops rather than using that default until a valid endpoint is saved or the setting is reset."},
		"revision":            map[string]any{"type": "integer", "minimum": 0, "description": "0 until the setting is first saved."},
		"updatedAt":           map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"updatedBy":           map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
	})
	schemas["RuntimeFeaturePrerequisiteV1"] = closedOpenAPIObject([]string{"kind", "feature", "keys", "guide"}, map[string]any{
		"kind":    map[string]any{"type": "string", "enum": []string{"start-up", "feature", "host"}, "description": "Where it is supplied: start-up configuration, another feature, or an operator command on the host."},
		"feature": map[string]any{"type": []string{"string", "null"}, "description": "The id of the feature this one needs; null unless kind is feature."},
		"keys":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "The configuration keys to set at start-up, never their values."},
		"guide":   map[string]any{"type": []string{"string", "null"}, "description": "The operator guide section about it."},
	})
	schemas["RuntimeFeatureStatusV1"] = closedOpenAPIObject([]string{"id", "name", "state", "detail", "settingKey", "issue", "prerequisite", "connector"}, map[string]any{
		"id":         map[string]any{"type": "string"},
		"name":       map[string]any{"type": "string"},
		"state":      map[string]any{"type": "string", "enum": []string{"on", "off", "needs-setup", "unavailable", "unknown"}, "description": "unknown: what decides the state could not be read; it is never a deliberate off."},
		"detail":     map[string]any{"type": "string"},
		"settingKey": nullableString,
		"issue":      nullableInteger,
		"prerequisite": map[string]any{"description": "What a feature that needs setup is missing; null otherwise.",
			"oneOf": []map[string]any{{"$ref": "#/components/schemas/RuntimeFeaturePrerequisiteV1"}, {"type": "null"}}},
		"connector": map[string]any{"type": []string{"string", "null"}, "enum": []any{"push-certificate", "service-certificates", "identity-provider", "notification-sink", "apps-token", nil}, "description": "The connector that supplies what the feature uses."},
	})
	readResponse := closedOpenAPIObject([]string{"settings", "features", "notices", "writeAvailable"}, map[string]any{
		"settings": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/RuntimeSettingV1"}},
		"features": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/RuntimeFeatureStatusV1"}},
		"notices": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "By setting key, what elsewhere on the server stops a setting from working, in plain words. A setting with nothing to say is absent. Profiles are named only to a reader who also holds fleet.read."},
		"writeAvailable": map[string]any{"type": "boolean", "description": "Whether the reading browser session holds governance.mutate. Updates recheck it."},
	})
	updateResponse := closedOpenAPIObject([]string{"setting"}, map[string]any{"setting": map[string]any{"$ref": "#/components/schemas/RuntimeSettingV1"}})
	mutation := closedOpenAPIObject([]string{"expectedRevision"}, map[string]any{
		"value":            value,
		"reset":            map[string]any{"type": "boolean", "const": true, "description": "Return the setting to following the product default. Send it instead of value."},
		"expectedRevision": map[string]any{"type": "integer", "minimum": 0, "description": "The revision the caller read; 0 for a setting never saved."},
	})
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}
	fetchSite := map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
	fetchMode := map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}
	readParameters := []map[string]any{csrf, fetchSite, fetchMode}
	updateParameters := append(append([]map[string]any{}, readParameters...),
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		map[string]any{"name": "key", "in": "path", "required": true, "schema": map[string]any{"type": "string", "maxLength": 96}},
	)
	historyEntry := closedOpenAPIObject([]string{"at", "actorUserId", "revision", "before", "after", "beforeFollowsDefault", "afterFollowsDefault"}, map[string]any{
		"at":                   map[string]any{"type": "string", "format": "date-time"},
		"actorUserId":          map[string]any{"type": "string", "description": "The user who made the change; empty when the audit fact has no actor."},
		"revision":             map[string]any{"type": "integer", "minimum": 1},
		"before":               value,
		"after":                map[string]any{"description": "The value saved; the product default at the time of reading for a reset.", "oneOf": value["oneOf"]},
		"beforeFollowsDefault": map[string]any{"type": "boolean"},
		"afterFollowsDefault":  map[string]any{"type": "boolean", "description": "True for a reset."},
	})
	schemas["RuntimeSettingHistoryEntryV1"] = historyEntry
	historyResponse := closedOpenAPIObject([]string{"key", "entries", "truncated"}, map[string]any{
		"key":       map[string]any{"type": "string"},
		"entries":   map[string]any{"type": "array", "maxItems": runtimesettings.HistoryLimit, "items": map[string]any{"$ref": "#/components/schemas/RuntimeSettingHistoryEntryV1"}},
		"truncated": map[string]any{"type": "boolean", "description": "True when the setting has older changes that are not listed."},
	})
	failure := func(description string) map[string]any { return map[string]any{"description": description} }
	addIntuneSettingsOpenAPI(paths, security, readParameters, failure)
	paths["/api/v1/settings/runtime"] = map[string]any{
		"get": map[string]any{
			"summary":     "Read every runtime setting and the server's feature status",
			"description": "Every setting the server does not need to start, with its shipped default, effective value and last change, and each capability this process composed (on, off, needs setup, unavailable or unknown). Requires governance.read.",
			"security":    security,
			"parameters":  readParameters,
			"responses": map[string]any{
				"200": map[string]any{"description": "Runtime settings and feature status", "content": map[string]any{"application/json": map[string]any{"schema": readResponse}}},
				"400": failure("Invalid browser request"), "401": failure("Unauthorized"), "403": failure("Forbidden"), "503": failure("Service unavailable"),
			},
		},
	}
	paths["/api/v1/settings/runtime/{key}/history"] = map[string]any{
		"get": map[string]any{
			"summary":     "Read one runtime setting's change history",
			"description": "The audited changes of one setting, newest first, at most 100, and whether older ones are left out: who, when, and the value before and after. Runtime settings hold no secret material. Requires audit.read, which is separate from governance.read.",
			"security":    security,
			"parameters": append(append([]map[string]any{}, readParameters...),
				map[string]any{"name": "key", "in": "path", "required": true, "schema": map[string]any{"type": "string", "maxLength": 96}}),
			"responses": map[string]any{
				"200": map[string]any{"description": "The setting's history", "content": map[string]any{"application/json": map[string]any{"schema": historyResponse}}},
				"400": failure("Invalid browser request"), "401": failure("Unauthorized"), "403": failure("Forbidden"), "404": failure("No setting has this key"), "503": failure("Service unavailable"),
			},
		},
	}
	paths["/api/v1/settings/runtime/{key}"] = map[string]any{
		"put": map[string]any{
			"summary":     "Change one runtime setting, or reset it to the product default",
			"description": "Stores a new value, or with reset true returns the setting to following the product default, when expectedRevision is still current; a reset moves the revision on, so an edit made before it is a 409. Requires governance.mutate. Changing or resetting mdm.push.signingEndpoint requires exact Owner or Admin authority, and a browser also needs recent in-session confirmation. The change takes effect at the setting's next read. An issuer's admitted agent credential records its exact use; its settings.runtime.changed audit event omits before and after values, which remain available in Settings history. An Idempotency-Key is refused; a replay with the old revision is a 409.",
			"security":    security,
			"parameters":  updateParameters,
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": mutation}}},
			"responses": map[string]any{
				"200": map[string]any{"description": "The setting as stored", "content": map[string]any{"application/json": map[string]any{"schema": updateResponse}}},
				"400": failure("invalid-request, or invalid-value for a value outside the setting's kind or bounds, or invalid-combination for a value that breaks the order atMostSetting or atLeastSetting states"), "401": failure("Unauthorized"), "403": failure("Forbidden, or step-up-required for the signing URL"), "404": failure("No setting has this key"), "409": failure("invalid-state: the setting changed since it was read"), "503": failure("Service unavailable"),
			},
		},
	}
	addCodeOwnedConflict(paths["/api/v1/settings/runtime/{key}"].(map[string]any)["put"].(map[string]any))
}
