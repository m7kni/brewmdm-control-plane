package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/migrationwave"
)

// vocabulary turns a closed set of names into an OpenAPI enum.
func vocabulary[Name ~string](names []Name) map[string]any {
	values := make([]string, len(names))
	for index, name := range names {
		values[index] = string(name)
	}
	return map[string]any{"type": "string", "enum": values}
}

func addMigrationWaveOpenAPI(document map[string]any, config *MigrationWaveRoutesConfig) {
	if config == nil {
		return
	}
	limits, err := adminapi.MigrationWaveLimitsV1()
	if err != nil {
		return
	}
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	array := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	described := func(schema map[string]any, description string) map[string]any {
		schema["description"] = description
		return schema
	}
	id := map[string]any{"type": "string", "format": "uuid"}
	text := map[string]any{"type": "string"}
	date := map[string]any{"type": "string", "format": "date-time"}
	nullableText := map[string]any{"type": []string{"string", "null"}}
	nullableDate := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	count := map[string]any{"type": "integer", "minimum": 0}
	revision := map[string]any{"type": "integer", "minimum": 1}
	flag := map[string]any{"type": "boolean"}

	wave := func(extra map[string]any) map[string]any {
		properties := map[string]any{
			"id": id, "name": text, "note": nullableText,
			"plannedDeadline": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "A planning date for people. It is never sent to Apple by itself."},
			"revision":        revision, "createdAt": date, "updatedAt": date, "closedAt": nullableDate,
		}
		names := []string{"id", "name", "note", "plannedDeadline", "revision", "createdAt", "updatedAt", "closedAt"}
		for _, name := range []string{"deviceCount", "counts", "reasons", "readiness"} {
			if schema, ok := extra[name]; ok {
				properties[name] = schema
				names = append(names, name)
			}
		}
		return closedOpenAPIObject(names, properties)
	}
	schemas["MigrationWaveCountsV1"] = closedOpenAPIObject([]string{"waiting", "moved", "failed"}, map[string]any{"waiting": count, "moved": count, "failed": count})
	schemas["MigrationWaveStateV1"] = vocabulary(migrationwave.States())
	schemas["MigrationWaveReasonV1"] = described(vocabulary(migrationwave.Reasons()), "Why a device is in its state. Each reason belongs to one state, and the first that applies is given.")
	schemas["MigrationWaveV1"] = wave(nil)
	schemas["MigrationWaveSummaryV1"] = wave(map[string]any{"deviceCount": count, "counts": ref("MigrationWaveCountsV1")})
	available := func(description string) map[string]any {
		return described(closedOpenAPIObject([]string{"available", "unavailable", "obstacles"}, map[string]any{
			"available": count, "unavailable": count,
			"obstacles": array(closedOpenAPIObject([]string{"obstacle", "count"}, map[string]any{"obstacle": ref("MigrationWaveObstacleV1"), "count": count})),
		}), description)
	}
	schemas["MigrationWaveObstacleV1"] = described(vocabulary(migrationwave.ScheduleObstacles()), "Why a request to schedule, reschedule or cancel a migration leaves a device out.")
	schemas["MigrationWaveReadinessV1"] = closedOpenAPIObject([]string{"items", "schedulable", "manageable", "serverId"}, map[string]any{
		"items": array(closedOpenAPIObject([]string{"item", "platform", "status", "cause", "observedAt"}, map[string]any{
			"item":       vocabulary(migrationwave.ReadinessItemNames()),
			"platform":   nullable(map[string]any{"type": "string", "enum": []string{"macos", "ios", "ipados"}, "description": "Set for an enrolment profile."}),
			"status":     described(vocabulary(migrationwave.ReadinessStatuses()), "A blocker stops devices moving. A warning does not."),
			"cause":      nullable(vocabulary(migrationwave.ReadinessCauses())),
			"observedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "The last complete read from Apple behind this item."},
		})),
		"schedulable": available("The devices that have not moved, by whether a migration deadline can be set for them now."),
		"manageable":  available("The devices that have not moved, by whether their pending migration can be rescheduled or cancelled now."),
		"serverId":    map[string]any{"type": []string{"string", "null"}, "description": "This service's ID in Apple Business. Null when it is not connected."},
	})
	schemas["MigrationWaveDetailV1"] = wave(map[string]any{
		"deviceCount": count, "counts": ref("MigrationWaveCountsV1"),
		"reasons": array(closedOpenAPIObject([]string{"state", "reason", "count"}, map[string]any{
			"state": ref("MigrationWaveStateV1"), "reason": ref("MigrationWaveReasonV1"), "count": count,
		})),
		"readiness": ref("MigrationWaveReadinessV1"),
	})
	schemas["MigrationWaveDeviceV1"] = closedOpenAPIObject(
		[]string{"serialNumber", "note", "addedAt", "productFamily", "state", "reason", "flags", "setup", "enrolmentId", "movedAt", "deadline", "refusal", "appleCause", "appleObservedAt"},
		map[string]any{
			"serialNumber": text, "note": nullableText, "addedAt": date,
			"productFamily":   map[string]any{"type": []string{"string", "null"}, "description": "Apple's product family, such as Mac, iPhone or iPad."},
			"state":           ref("MigrationWaveStateV1"),
			"reason":          ref("MigrationWaveReasonV1"),
			"flags":           array(vocabulary(migrationwave.Flags())),
			"setup":           nullable(described(vocabulary(migrationwave.Setups()), "For a managed migration: held at Setup Assistant, ready, or incomplete when the hold reached its time limit first.")),
			"enrolmentId":     map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
			"movedAt":         nullableDate,
			"deadline":        map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "The migration deadline Apple holds for the device."},
			"refusal":         nullable(closedOpenAPIObject([]string{"stage", "cause"}, map[string]any{"stage": text, "cause": text})),
			"appleCause":      nullableText,
			"appleObservedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "When Apple last answered for this device. Apple's state can lag."},
		})
	details := func() map[string]any {
		return map[string]any{
			"name":            map[string]any{"type": "string", "minLength": 1, "description": "Unique among all waves, closed ones too."},
			"note":            nullableText,
			"plannedDeadline": nullableDate,
		}
	}
	schemas["MigrationWaveCreateV1"] = closedOpenAPIObject([]string{"name"}, details())
	update := details()
	update["expectedRevision"] = revision
	schemas["MigrationWaveUpdateV1"] = closedOpenAPIObject([]string{"name", "note", "plannedDeadline", "expectedRevision"}, update)
	line := map[string]any{"type": "integer", "minimum": 1, "description": "The line of a text import, or the position in a JSON list."}
	schemas["MigrationWaveAddV1"] = closedOpenAPIObject([]string{"devices"}, map[string]any{
		"devices":     map[string]any{"type": "array", "minItems": 1, "items": closedOpenAPIObject([]string{"serialNumber"}, map[string]any{"serialNumber": text, "note": nullableText})},
		"skipInvalid": described(map[string]any{"type": "boolean", "default": false}, "Add the valid devices and leave out the invalid ones. Without it one invalid device adds nothing."),
	})
	placed := closedOpenAPIObject([]string{"line", "serialNumber"}, map[string]any{"line": line, "serialNumber": text})
	schemas["MigrationWaveAddResultV1"] = closedOpenAPIObject([]string{"applied", "revision", "added", "alreadyInWave", "inOtherWave", "invalid"}, map[string]any{
		"applied":       described(map[string]any{"type": "boolean"}, "False when an invalid device stopped the whole request. Then only invalid is filled."),
		"revision":      revision,
		"added":         array(placed),
		"alreadyInWave": array(placed),
		"inOtherWave":   array(closedOpenAPIObject([]string{"line", "serialNumber", "waveId", "waveName"}, map[string]any{"line": line, "serialNumber": text, "waveId": id, "waveName": text})),
		"invalid":       array(closedOpenAPIObject([]string{"line", "serialNumber", "cause"}, map[string]any{"line": line, "serialNumber": text, "cause": vocabulary(migrationwave.InvalidCauses())})),
	})

	schemas["MigrationWaveActivityRequestV1"] = closedOpenAPIObject([]string{"type", "confirmedServerId", "expectedRevision"}, map[string]any{
		"type":              vocabulary(migrationwave.ActivityTypes()),
		"deadline":          map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "Required to schedule or change a deadline, and absent or null to cancel."},
		"confirmedServerId": map[string]any{"type": "string", "description": "The Apple Business service the caller confirmed. The wave's readiness gives it as serverId."},
		"expectedRevision":  revision,
	})
	schemas["MigrationWaveActivityResultV1"] = closedOpenAPIObject([]string{"activity", "submittedDevices", "remainingDevices", "skipped"}, map[string]any{
		"activity": nullable(described(closedOpenAPIObject([]string{"id", "type", "outcome", "cause", "deadline", "requestedAt", "resolvedAt"}, map[string]any{
			"id": id, "type": vocabulary(migrationwave.ActivityTypes()),
			"outcome": vocabulary([]applebusiness.ActivityOutcome{applebusiness.ActivitySubmitted, applebusiness.ActivityRefused, applebusiness.ActivityUnknown}),
			"cause":   nullableText, "deadline": nullableDate, "requestedAt": date, "resolvedAt": nullableDate,
		}), "The recorded request. Null when no device of the wave was ready for one.")),
		"submittedDevices": described(map[string]any{"type": "integer", "minimum": 0, "maximum": applebusiness.MaxActivityDevices()}, "The devices the request named, whatever its outcome."),
		"remainingDevices": described(map[string]any{"type": "integer", "minimum": 0}, "The devices another request would name next."),
		"skipped":          array(closedOpenAPIObject([]string{"reason", "count"}, map[string]any{"reason": ref("MigrationWaveObstacleV1"), "count": count})),
	})

	envelope := closedOpenAPIObject([]string{"wave"}, map[string]any{"wave": ref("MigrationWaveV1")})
	parameter := func(name, description string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "description": description, "schema": schema}
	}
	waveID := map[string]any{"name": "waveId", "in": "path", "required": true, "schema": id}
	operation := func(description string, body, result map[string]any, success string, parameters ...map[string]any) map[string]any {
		described := waveSixBrowserOperation(description, body, result, success)
		if len(parameters) != 0 {
			described["parameters"] = parameters
		}
		responses := described["responses"].(map[string]any)
		if len(parameters) != 0 && parameters[0]["name"] == "waveId" {
			responses["404"] = map[string]any{"description": "Migration wave not found"}
		}
		if body != nil {
			responses["413"] = map[string]any{"description": "request-too-large"}
		}
		return described
	}
	refusal := func(operation map[string]any, description string) map[string]any {
		operation["responses"].(map[string]any)["409"] = map[string]any{"description": description}
		return operation
	}

	paths[migrationWavesPath] = map[string]any{
		"get": operation("List open migration waves, newest first, with their devices counted by state. A migration wave is a planning list of serial numbers: it grants no enrolment or device authority.", nil,
			closedOpenAPIObject([]string{"waves", "nextCursor"}, map[string]any{"waves": map[string]any{"type": "array", "maxItems": limits.OpenWaves, "items": ref("MigrationWaveSummaryV1")}, "nextCursor": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}}), "200",
			parameter("closed", "List closed waves instead of open ones.", flag), parameter("cursor", "The nextCursor of the page before.", id)),
		"post": refusal(operation("Create a migration wave.", ref("MigrationWaveCreateV1"), envelope, "201"),
			"migration-wave-name-taken or too-many-open-migration-waves"),
	}
	paths[migrationWaveAppleDevicesPath] = map[string]any{
		"get": operation("Read the devices of the last complete Apple Business list that are neither enrolled here nor in an open migration wave, in serial number order.", nil,
			closedOpenAPIObject([]string{"observedAt", "devices", "nextCursor"}, map[string]any{
				"observedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "When the list was last read in full. Null when it never was."},
				"devices": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": closedOpenAPIObject([]string{"serialNumber", "productFamily", "assignedHere"}, map[string]any{
					"serialNumber": text, "productFamily": nullableText, "assignedHere": described(map[string]any{"type": "boolean"}, "Apple already assigns the device to this service."),
				})},
				"nextCursor": nullableText,
			}), "200",
			parameter("search", "Any part of a serial number.", text), parameter("cursor", "The nextCursor of the page before.", text)),
	}
	paths[migrationWavePath] = map[string]any{
		"get": operation("Read a migration wave with its devices counted by state and reason, and what stands between it and moving them.", nil,
			closedOpenAPIObject([]string{"wave"}, map[string]any{"wave": ref("MigrationWaveDetailV1")}), "200", waveID),
		"put": refusal(operation("Replace an open migration wave's name, note and planned deadline.", ref("MigrationWaveUpdateV1"), envelope, "200", waveID),
			"migration-wave-changed, migration-wave-closed or migration-wave-name-taken"),
	}
	paths[migrationWaveClosePath] = map[string]any{"post": refusal(operation("Close a migration wave for good. Its devices stay readable and may join another open wave.", closedOpenAPIObject([]string{}, map[string]any{}), envelope, "200", waveID),
		"migration-wave-closed")}
	add := refusal(operation("Add devices to an open migration wave, as JSON or as text with one serial number per line and an optional comma and note. Serial numbers are trimmed and upper-cased. A device is in at most one open wave.", ref("MigrationWaveAddV1"), ref("MigrationWaveAddResultV1"), "200",
		waveID, parameter("skipInvalid", "For a text import: add the valid lines and leave out the invalid ones.", flag)),
		"migration-wave-closed or too-many-migration-wave-devices")
	content := add["requestBody"].(map[string]any)["content"].(map[string]any)
	content["text/plain"], content["text/csv"] = map[string]any{"schema": text}, map[string]any{"schema": text}
	paths[migrationWaveDevicesPath] = map[string]any{
		"get": operation("Read a migration wave's devices in serial number order, each with one state and reason derived from a single snapshot.", nil,
			closedOpenAPIObject([]string{"devices", "nextCursor"}, map[string]any{"devices": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MigrationWaveDeviceV1")}, "nextCursor": nullableText}), "200",
			waveID, parameter("state", "Only devices in this state.", ref("MigrationWaveStateV1")), parameter("reason", "Only devices with this reason.", ref("MigrationWaveReasonV1")), parameter("cursor", "The nextCursor of the page before.", text)),
		"post": add,
	}
	paths[migrationWaveDevicesRemovePath] = map[string]any{"post": operation("Remove devices from a migration wave, open or closed.",
		closedOpenAPIObject([]string{"serialNumbers"}, map[string]any{"serialNumbers": map[string]any{"type": "array", "minItems": 1, "maxItems": limits.DevicesPerWave, "items": text}}),
		closedOpenAPIObject([]string{"revision", "removed", "notInWave"}, map[string]any{"revision": revision, "removed": array(text), "notInWave": array(text)}), "200", waveID)}
	activity := refusal(operation("Ask Apple Business to schedule, reschedule or cancel the migration of the next devices of an open migration wave, up to the most one Apple request takes. Repeat it while remainingDevices is above zero, and stop at the first outcome that is not submitted. A 202 is acceptance by Apple, not completion. Nothing is retried automatically. Requires mdm.ade.manage and device-groups.read.",
		ref("MigrationWaveActivityRequestV1"), ref("MigrationWaveActivityResultV1"), "202", waveID),
		"migration-wave-changed, migration-wave-closed, migration-wave-not-ready, migration-deadline-out-of-bounds, apple-business-service-changed or apple-business-not-connected")
	activity["responses"].(map[string]any)["200"] = map[string]any{"description": "No device was ready, or Apple refused the request or its outcome is unknown", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": ref("MigrationWaveActivityResultV1")}}}
	paths[migrationWaveActivitiesPath] = map[string]any{"post": activity}
	addBrowserSessionPaths(document, paths)
}
