package httpapi

import (
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
)

func mdmLayerSourceOpenAPI() map[string]any {
	id := map[string]any{"type": "string", "format": "uuid"}
	positive := map[string]any{"type": "integer", "minimum": 1}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{schema, {"type": "null"}}}
	}
	return closedOpenAPIObject([]string{"assignmentId", "revision", "authoringKind", "selectorKind", "selectorId", "selectorRevision", "groupPriority"}, map[string]any{
		"assignmentId": id, "revision": positive, "authoringKind": map[string]any{"type": "string"},
		"selectorKind": map[string]any{"type": "string", "enum": []string{"device", "group", "all-devices"}}, "selectorId": id,
		"selectorRevision": nullable(positive), "groupPriority": nullable(map[string]any{"type": "integer"}), "groupPriorityRevision": positive,
	})
}

func mdmLayerConflictOpenAPI() map[string]any {
	return closedOpenAPIObject([]string{"key", "claimants"}, map[string]any{
		"key": map[string]any{"type": "string"}, "claimants": map[string]any{"type": "array", "items": mdmLayerSourceOpenAPI()},
	})
}

// The source view exposes no payload values or observed-effect claim.
func addMDMConfigurationReadOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{schema, {"type": "null"}}}
	}
	text := map[string]any{"type": "string"}
	identifier := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	integer := map[string]any{"type": "integer", "minimum": 0}
	codes := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	array := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	source := mdmLayerSourceOpenAPI()
	evaluation := closedOpenAPIObject([]string{"id", "status", "targeting", "evaluatedAt"}, map[string]any{
		"id": identifier, "status": text, "targeting": codes("live", "carried-forward", "none"), "evaluatedAt": timestamp,
	})
	delivery := closedOpenAPIObject([]string{"desiredRoute", "transitionState"}, map[string]any{"desiredRoute": text, "transitionState": text, "issue": profileDeliveryIssueOpenAPI()})
	observation := closedOpenAPIObject([]string{"status", "reason"}, map[string]any{"status": codes("unavailable"), "reason": codes("authentication-bound-profile-evidence-unavailable")})
	intent := closedOpenAPIObject([]string{"kind", "sourceKind", "id", "identifier", "name", "class", "desired", "state", "delivery", "revisionId", "type", "payloadTypes"}, map[string]any{
		"kind": codes("profile", "declaration"), "sourceKind": codes("direct", "cohort", "all-devices"), "id": identifier, "identifier": text, "name": nullable(text),
		"class": nullable(codes("configuration", "activation", "asset", "management")), "desired": codes("present", "absent"),
		"state": nullable(codes("OK", "WARN", "FAIL")), "delivery": nullable(delivery),
		"revisionId": nullable(identifier), "type": nullable(text), "payloadTypes": array(text),
	})
	entry := closedOpenAPIObject([]string{"sourceKind", "key", "name", "desired", "targeting", "source", "suppressedSources", "delivery", "observation"}, map[string]any{
		"sourceKind": codes("layer", "cohort", "all-devices", "standing-all-devices"), "key": text, "name": text, "desired": codes("present", "absent"), "targeting": codes("live", "carried-forward"), "source": source,
		"selectorName": text, "suppressedSources": array(source), "delivery": nullable(delivery), "observation": observation,
	})
	withheld := closedOpenAPIObject([]string{"key", "kind", "withheldSince"}, map[string]any{
		"key": text, "kind": codes("grant", "revocation", "change"), "withheldSince": timestamp, "acceptedSource": source, "candidateSource": source,
	})
	conflict := mdmLayerConflictOpenAPI()
	overlapSource := closedOpenAPIObject([]string{"kind", "id", "identifier", "name", "type", "key"}, map[string]any{
		"kind": codes("profile", "declaration"), "id": identifier, "identifier": text, "name": nullable(text), "type": text, "key": text,
	})
	overlap := closedOpenAPIObject([]string{"setting", "sources"}, map[string]any{"setting": text, "sources": map[string]any{"type": "array", "minItems": 2, "items": overlapSource}})
	clashSource := closedOpenAPIObject([]string{"kind", "id", "identifier", "name"}, map[string]any{"kind": codes("profile"), "id": identifier, "identifier": text, "name": nullable(text)})
	clash := closedOpenAPIObject([]string{"payloadType", "sources"}, map[string]any{"payloadType": text, "sources": map[string]any{"type": "array", "minItems": 2, "items": clashSource}})
	response := closedOpenAPIObject([]string{"enrolmentId", "status", "acceptedGeneration", "pending", "evaluation", "entries", "intents", "withheld", "conflicts", "settingOverlaps", "settingOverlapsTruncated", "singleCopyClashes"}, map[string]any{
		"enrolmentId": identifier, "status": codes("unavailable", "pending", "evaluated"), "acceptedGeneration": integer, "pending": map[string]any{"type": "boolean"},
		"evaluation": nullable(evaluation), "entries": array(entry), "intents": array(intent), "withheld": array(withheld), "conflicts": array(conflict),
		"settingOverlaps": array(overlap), "settingOverlapsTruncated": map[string]any{"type": "boolean"},
		"singleCopyClashes": array(clash),
	})
	paths["/api/v1/mdm/enrolments/{enrolmentId}/configuration"] = map[string]any{"get": map[string]any{
		"summary":     "Read every configuration source for an enrolment: layer entries, direct profile intents, and direct or cohort declarations",
		"description": "Requires fleet.read reauthorized in the read snapshot. Accepted provenance is historical; latest evaluation and delivery workflow never prove current device application. Entries are the accepted layer generation. Intents are direct profile intents and operator-authored declarations assigned directly or by a cohort. When the materialised cohort assignment was targeted through All devices (macOS), its sourceKind is all-devices. An accepted standing profile selector appears as standing-all-devices when it wins, including for iPhone and iPad. An excluded enrolment does not get that claim, and a winning device exception retains its device provenance. A declaration state is the builder library word (OK, WARN, FAIL) taken only from a status report of the device's current authentication generation, and is null for a profile intent because profile workflow evidence is not generation-bound. Each intent also names its display name (null when none was set), its content revision by stored id (revisionId: a declaration's current revision, or a profile's desired body, or its applied body while a removal is in flight; null when no body is recorded) and its Apple type (type for a declaration; payloadTypes for a profile). No body digest or server token is returned. Device and user-channel enrolments are readable; a user-channel enrolment has no layer state. settingOverlaps warns about each setting that two or more payloads assigned to the enrolment both set (a declaration and a profile carrying the same Apple setting, two profiles of one payload type, or two settings declarations of one type): it names each payload (kind, the assignment id its intent is listed under, identifier, display name) and the Apple key it writes. Only keys Apple's schema defines are compared or named. An overlap never refuses an assignment; Apple's merge or precedence for the setting decides the device's value. It lists at most the read's item budget, and settingOverlapsTruncated is true when more exist. singleCopyClashes lists, on an iPhone or iPad, each payload type Apple allows only once that two or more assigned profiles carry, naming the profiles: only one of them can install, so put the payload in one profile. Such a type is left out of settingOverlaps between those profiles. It refuses no assignment. No payloads, server tokens or raw values are returned. Query, body, Content-Type, Content-Encoding and Idempotency-Key are refused. Every other list fails closed on overflow without truncation.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "enrolmentId", "in": "path", "required": true, "schema": identifier},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "Layer entries (accepted source history, observations explicitly unavailable), direct and cohort intents, and the separate latest evaluation", "content": map[string]any{"application/json": map[string]any{"schema": response}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "Missing enrolment"}, "503": map[string]any{"description": "Unavailable or over budget; no partial view substituted"},
		},
	}}
	requirement := closedOpenAPIObject([]string{"name", "group", "value", "masked"}, map[string]any{"name": text, "group": text, "value": map[string]any{"description": "Configured value or null when hidden."}, "masked": map[string]any{"type": "boolean"}})
	setting := closedOpenAPIObject([]string{"key", "required", "others", "rule"}, map[string]any{"key": text, "required": nullable(requirement), "others": array(requirement), "rule": text})
	settings := closedOpenAPIObject([]string{"enrolmentId", "rows", "partial"}, map[string]any{"enrolmentId": identifier, "rows": array(setting), "partial": map[string]any{"type": "boolean"}})
	sourceOp := paths["/api/v1/mdm/enrolments/{enrolmentId}/configuration"].(map[string]any)["get"].(map[string]any)
	for path, description := range map[string]string{settingsPath: "Requires fleet.read on this enrolment. Returns named settings and precedence without values.", settingsPath + "/values": "Requires a fresh Owner or Admin session. The value view is audited and secrets remain masked."} {
		paths[path] = map[string]any{"get": map[string]any{"summary": "Read effective settings and their sources", "description": description, "security": sourceOp["security"], "parameters": sourceOp["parameters"], "responses": map[string]any{
			"200": map[string]any{"description": "Required settings, other claims and selection rules", "content": map[string]any{"application/json": map[string]any{"schema": settings}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"}, "404": map[string]any{"description": "Missing enrolment"}, "503": map[string]any{"description": "Unavailable"},
		}}}
	}
	limits, err := layerread.GroupOverlapLimitsV1()
	if err != nil {
		panic(err)
	}
	boolean := map[string]any{"type": "boolean"}
	layerIdentity := closedOpenAPIObject([]string{"enrolmentId", "key", "assignmentId", "assignmentRevision", "otherAssignmentId", "otherRevision", "otherSelector", "outcome"}, map[string]any{
		"enrolmentId": identifier, "key": text, "assignmentId": identifier, "assignmentRevision": integer,
		"otherAssignmentId": identifier, "otherRevision": integer, "otherSelector": codes("device", "group", "all-devices"), "outcome": codes("selected", "suppressed", "conflict"),
	})
	fleetClaim := closedOpenAPIObject([]string{"enrolmentId", "key", "assignmentId", "revision"}, map[string]any{
		"enrolmentId": identifier, "key": text, "assignmentId": identifier, "revision": integer,
	})
	groupOverlap := closedOpenAPIObject([]string{"payload", "comparison", "members", "checked", "unmatched", "agentless", "held", "uncomparable", "truncated", "pending", "affected"}, map[string]any{
		"payload":    closedOpenAPIObject([]string{"kind", "id", "identifier", "name"}, map[string]any{"kind": codes("profile", "declaration"), "id": identifier, "identifier": text, "name": nullable(text)}),
		"comparison": codes(layerread.ComparisonFull, layerread.ComparisonPartial, layerread.ComparisonNone),
		"members":    integer, "checked": integer, "unmatched": integer, "agentless": integer, "held": integer, "uncomparable": integer, "truncated": boolean, "pending": boolean,
		"affected":              array(closedOpenAPIObject([]string{"enrolmentId", "overlaps", "singleCopyClashes"}, map[string]any{"enrolmentId": identifier, "overlaps": array(overlap), "singleCopyClashes": array(clash)})),
		"layerIdentityOverlaps": array(layerIdentity),
		"fleetClaims":           array(fleetClaim),
	})
	groupList := map[string]any{"type": "array", "maxItems": limits.Groups, "items": identifier}
	paths[mdmGroupSettingOverlapsPath] = map[string]any{"get": map[string]any{
		"operationId": "readMDMGroupSettingOverlaps",
		"summary":     "Warn which members of groups already have a setting the payload being assigned to the groups also sets",
		"description": fmt.Sprintf("Requires fleet.read and device-groups.read together, reauthorized in the read snapshot before anything is resolved, and operations.read too with layerAssignmentId; a read-scoped token is never enough. Names the payload by layerAssignmentId (a standing group or all-devices profile assignment; the persisted selector is the target, and no other parameter is accepted) or by kind and sourceId (the declaration, or the one stored profile, a cohort workload has as its source) with one or more groupId (a cohort publish's included groups; excludeGroupId members are left out). It compares the payload with what each member of the groups already has assigned and lists each setting both set, naming both payloads and the Apple key each writes. For an iPhone or iPad member, singleCopyClashes names each payload type Apple allows only once that the payload and a profile the member already has both carry, so only one can install. affected lists only members with such a setting or payload type. members counts the enabled device enrolments the assignment reaches through its groups: those matched to a group endpoint and agentless members, for a cohort publish only the macOS ones of a dynamic group. checked is how many were compared, at most %d, and truncated says the read's bounds left some out. unmatched counts group devices with no such enrolment, agentless the agentless members the assignment does not reach, and held, for a standing group profile assignment, the members that still have a direct profile assignment, onto which the layer evaluation does not apply a group profile: none of these is compared. uncomparable counts checked members that also have an assigned payload whose settings cannot be read or that holds managed preference domains, which can set what the payload sets and are not compared. comparison is full, partial when the payload also sets something that is not compared (such as a custom preference domain), or none when it sets nothing that can be compared, and then no member is. pending is true while work that can change what a checked member has assigned is queued, withheld, refused or blocked. An empty affected list is proof of no overlap only when comparison is full, pending is false, truncated is false and uncomparable is 0, and then only for the checked members. For standing all-devices, coverage includes only bounded, already evaluated enrolments, not future eligibility. layerIdentityOverlaps names the exact competing revisions and selected, suppressed or conflict outcome for the same canonical layer key. It is separate from Apple-key overlap and is not proof of delivery. Key names only, never a value. fleetClaims, for a cohort publish of a declaration, lists each member whose latest settled evaluation also took in a current all-devices native assignment of the same declaration (assignment id and revision, key name only); it is evaluation evidence, not proof of delivery. It never refuses an assignment.", limits.Members),
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "layerAssignmentId", "in": "query", "required": false, "schema": identifier},
			{"name": "kind", "in": "query", "required": false, "schema": codes("declaration", "profile")},
			{"name": "sourceId", "in": "query", "required": false, "schema": identifier},
			{"name": "groupId", "in": "query", "required": false, "style": "form", "explode": true, "schema": groupList},
			{"name": "excludeGroupId", "in": "query", "required": false, "style": "form", "explode": true, "schema": groupList},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{
			"200": map[string]any{"description": "The overlaps and the honest evaluation state", "content": map[string]any{"application/json": map[string]any{"schema": groupOverlap}}},
			"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"},
			"404": map[string]any{"description": "Missing payload, assignment or group"}, "503": map[string]any{"description": "Unavailable or over budget"},
		},
	}}
}
