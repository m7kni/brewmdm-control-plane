package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/groups"

func deviceGroupOpenAPISchema() map[string]any {
	uuid := map[string]any{"type": "string", "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	return closedOpenAPIObject([]string{"ownership", "id", "name", "description", "kind", "currentRevision", "memberCount", "endpointCount", "createdAt", "updatedAt"}, map[string]any{
		"ownership": nullableCodeOwnershipSchema(),
		"id":        uuid, "name": map[string]any{"type": "string"}, "description": nullableString,
		"kind":                     map[string]any{"type": "string", "enum": []string{groups.KindStatic, groups.KindDynamic}},
		"currentRevision":          map[string]any{"type": "integer", "minimum": 1},
		"memberCount":              map[string]any{"type": "integer", "minimum": 0, "description": "Total members of the current revision, including MDM-only enrolments."},
		"endpointCount":            map[string]any{"type": "integer", "minimum": 0, "description": "Agent endpoint members of the current revision."},
		"deviceReportedMembership": map[string]any{"type": "boolean", "description": "True when the group rule or a referenced group reads device-reported facts that can change membership."},
		"createdAt":                dateTime, "updatedAt": dateTime,
	})
}

func deviceGroupCurrentOpenAPISchema(ref func(string) map[string]any) map[string]any {
	member := closedOpenAPIObject([]string{"endpointId", "name", "platform", "liveness"}, map[string]any{
		"endpointId": map[string]any{"type": "string", "format": "uuid"},
		"name":       map[string]any{"type": "string"},
		"deviceName": map[string]any{"type": "string"}, "logicalName": map[string]any{"type": "string"}, "modelName": map[string]any{"type": "string"},
		"platform": map[string]any{"type": "string"},
		"liveness": map[string]any{"enum": []any{"never-seen", "current", "stale", nil}},
	})
	name := map[string]any{"type": []string{"string", "null"}}
	display := closedOpenAPIObject([]string{"deviceName", "logicalName", "modelName", "serialNumber", "platform", "modelFamily"}, map[string]any{
		"deviceName": name, "logicalName": name, "modelName": name, "serialNumber": name,
		"platform": name, "modelFamily": name,
	})
	text := map[string]any{"type": "string"}
	term := closedOpenAPIObject([]string{"fact", "op", "expected", "value", "observedAt", "verdict"}, map[string]any{
		"fact": text, "op": text, "expected": text,
		"value":      map[string]any{"type": []string{"string", "null"}},
		"observedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"verdict":    map[string]any{"enum": []string{"true", "false", "unknown"}},
	})
	directoryMember := closedOpenAPIObject([]string{"id", "kind", "terms"}, map[string]any{
		"id":    map[string]any{"type": "string", "format": "uuid"},
		"kind":  map[string]any{"enum": []string{"endpoint", "mdm"}},
		"terms": map[string]any{"type": "array", "items": term},
	})
	return closedOpenAPIObject([]string{"result"}, map[string]any{"result": closedOpenAPIObject(
		[]string{"group", "revision", "replayed"}, map[string]any{
			"group": ref("DeviceGroupV1"), "revision": ref("DeviceGroupRevisionV1"), "replayed": map[string]any{"type": "boolean"},
			"mdmDisplay":       map[string]any{"type": "object", "additionalProperties": display},
			"endpointMembers":  map[string]any{"type": "array", "items": member, "description": "Optional live display data for agent members, only when the actor has fleet.read. The incomplete response header signals omission or truncation at the byte cap."},
			"directoryMembers": map[string]any{"type": "array", "items": directoryMember, "description": "Current SCIM evidence for directory terms of the saved rule, not historical evaluation evidence. Requires fleet.metadata.read. BrewMDM-Directory-Members-Incomplete signals omission or truncation at the byte cap."},
		})})
}

func deviceGroupRevisionOpenAPISchema() map[string]any {
	uuid := map[string]any{"type": "string", "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	mdmMember := closedOpenAPIObject([]string{"enrolmentId", "source"}, map[string]any{
		"enrolmentId": uuid, "source": map[string]any{"const": groups.MemberSourceMDM},
	})
	return closedOpenAPIObject([]string{"groupId", "revision", "name", "description", "membershipDigest", "endpointIds", "mdmMembers", "createdByUserId", "createdAt"}, map[string]any{
		"groupId": uuid, "revision": map[string]any{"type": "integer", "minimum": 1}, "name": map[string]any{"type": "string"}, "description": nullableString,
		"membershipDigest": map[string]any{"type": "string"}, "endpointIds": map[string]any{"type": "array", "items": uuid},
		"mdmMembers": map[string]any{"type": "array", "items": mdmMember}, "createdByUserId": uuid, "createdAt": dateTime,
	})
}
