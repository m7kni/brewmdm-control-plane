package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// addMDMUpdateLatestOpenAPI documents the per-cohort enforce-latest intents.
// Composition calls it beside addMDMInactiveRetirementOpenAPI.
func addMDMUpdateLatestOpenAPI(document map[string]any, limits adminapi.Limits) {
	// The embedded limits files are validated at start-up, so a load failure
	// here can only leave the bounds out of the document, never invent them.
	if limits.SoftwareUpdateLatestMaximumDelayDays == 0 {
		limits, _ = adminapi.LimitsV1()
	}
	maximumDelayDays := limits.SoftwareUpdateLatestMaximumDelayDays
	cohort, _ := adminapi.CohortLimitsV1()
	reasonBytes := cohort.ReasonUTF8Bytes
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": "Z$"}
	localDeadline := map[string]any{"type": "string", "pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`, "description": "Device-local wall clock with no offset."}
	version := map[string]any{"type": "string", "pattern": `^[0-9]{1,4}(\.[0-9]{1,4}){0,2}$`}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	integer := func(minimum int) map[string]any { return map[string]any{"type": "integer", "minimum": minimum} }
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuidPattern := `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`
	role := map[string]any{"oneOf": []any{
		map[string]any{"type": "string", "enum": softwareupdate.LatestRoles},
		map[string]any{"type": "string", "format": "uuid", "pattern": uuidPattern},
	}, "description": "A default enrolment role or the UUID of one device group."}
	priority := map[string]any{"type": "integer", "format": "int32", "minimum": 0,
		"description": "Only for group policy scopes; zero deactivates the intent. Highest matching group priority wins; ties go to the lowest group UUID. No match uses the enrolment role."}
	mode := map[string]any{"type": "string", "enum": []string{softwareupdate.MajorUpgradesExclude, softwareupdate.MajorUpgradesInclude}}
	schemas["MDMUpdateLatestIntent"] = closedOpenAPIObject([]string{"delayDays", "deadlineTime", "majorUpgrades"}, map[string]any{
		"delayDays":     map[string]any{"type": "integer", "minimum": 0, "maximum": maximumDelayDays, "description": "Days after the later of the release's posting date and the day the intent was set."},
		"deadlineTime":  map[string]any{"type": "string", "pattern": `^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`, "description": "Device-local hh:mm:ss. Stated by the owner; there is no default."},
		"majorUpgrades": mode,
	})
	schemas["MDMUpdateLatestResolvedUpdate"] = closedOpenAPIObject([]string{"productVersion", "builds", "targetBuildVersion", "postingDate", "anchorDate", "delayDays", "releaseAgeDays", "deadline"}, map[string]any{
		"productVersion": version, "builds": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "targetBuildVersion": nullable(map[string]any{"type": "string"}),
		"postingDate": map[string]any{"type": "string", "format": "date"}, "anchorDate": map[string]any{"type": "string", "format": "date"}, "delayDays": integer(0), "releaseAgeDays": map[string]any{"type": "integer"}, "deadline": localDeadline,
	})
	hold := closedOpenAPIObject([]string{"version", "beforeDeadline", "afterDeadline"}, map[string]any{"version": version, "beforeDeadline": localDeadline, "afterDeadline": localDeadline})
	schemas["MDMUpdateLatestHold"] = hold
	schemas["MDMUpdateLatestResolution"] = closedOpenAPIObject([]string{"state", "reason", "effective", "candidate", "hold", "acknowledged"}, map[string]any{
		"state":  map[string]any{"type": "string", "enum": []string{"resolved", "held", "retained", "pending", "grouped", "unresolved"}, "description": "grouped: the cohort's devices need more than one enforcement, one per entry of groups, and effective is null. resolved: effective is the catalogue's target. held: the target would extend a deadline unacknowledged and effective is the prior. retained: no qualifying release is newer than the prior. pending: nothing qualifies and nothing is accepted. unresolved: the catalogue is not current or the cohort's input is unreadable."},
		"reason": map[string]any{"type": "string"}, "effective": nullable(ref("MDMUpdateLatestResolvedUpdate")), "candidate": nullable(ref("MDMUpdateLatestResolvedUpdate")),
		"hold": nullable(ref("MDMUpdateLatestHold")), "acknowledged": nullable(ref("MDMUpdateLatestHold")),
	})
	str := map[string]any{"type": "string"}
	schemas["MDMUpdateLatestGroup"] = closedOpenAPIObject([]string{"key", "hardware", "deviceIds", "aheadDeviceIds", "holdReason", "provisional", "resolution"}, map[string]any{
		"key": version, "hardware": map[string]any{"type": "array", "items": str}, "deviceIds": map[string]any{"type": "array", "items": str},
		"aheadDeviceIds": map[string]any{"type": "array", "items": str, "description": "Members whose reported OS version is already newer than key. They stay in the group and are asked for nothing."},
		"holdReason":     map[string]any{"type": "string", "enum": []string{"", softwareupdate.GroupHeldPriorUnpersisted}, "description": "Empty unless the group was given no enforcement because its deadline is not pinned. The owner routes always resolve against the stored group resolutions, so they do not produce it: a group with no stored resolution resolves and is stored, which pins its deadline. When set, the resolution is unresolved with no effective target, and nothing is published or withdrawn for it."},
		"provisional":    map[string]any{"type": "boolean", "description": "True when the group has no stored resolution and its deadline is not otherwise pinned: the deadline shown is counted from today and moves until it is stored. Resolving the cohorts stores it and fixes the deadline. Only a resolved group with no holdReason can be provisional."},
		"resolution":     ref("MDMUpdateLatestResolution"),
	})
	schemas["MDMUpdateLatestHeldDevice"] = closedOpenAPIObject([]string{"deviceId", "hardware", "reason", "detail"}, map[string]any{
		"deviceId": str, "hardware": str, "reason": map[string]any{"type": "string", "enum": []string{softwareupdate.HeldHardwareUnknown, softwareupdate.HeldOSVersionUnknown, softwareupdate.HeldHardwareUnlisted, softwareupdate.HeldTargetLowered}, "description": "target-lowered: a stored group resolution above the version the catalogue now offers this hardware still lists it; the device keeps that target and is not moved to a lower one."}, "detail": str,
	})
	schemas["MDMUpdateLatestStoredGroup"] = closedOpenAPIObject([]string{"key", "hardware", "accepted", "resolvedAt", "hold", "acknowledged", "vacatedAt"}, map[string]any{
		"key": version, "hardware": map[string]any{"type": "array", "items": str, "description": "The device identifiers the group covers, including any whose devices are held as target-lowered against it."},
		"accepted":   ref("MDMUpdateLatestResolvedUpdate"),
		"resolvedAt": map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "description": "When the accepted target or its deadline last changed."},
		"hold":       nullable(ref("MDMUpdateLatestHold")), "acknowledged": nullable(ref("MDMUpdateLatestHold")),
		"vacatedAt": nullable(map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "description": "Set while no device of the cohort is in the group. The stored resolution is kept and pins the deadline again if devices return."}),
	})
	stored := map[string]any{"type": "array", "items": ref("MDMUpdateLatestStoredGroup"), "description": "The persisted resolution of each hardware group, highest key first. A record is never deleted by re-resolution; clearing the intent removes them. A preview group with no record here is not stored yet."}
	groups := map[string]any{"type": "array", "items": ref("MDMUpdateLatestGroup"), "description": "One enforcement per hardware group of the cohort's devices. A device is in one group or held, never both."}
	held := map[string]any{"type": "array", "items": ref("MDMUpdateLatestHeldDevice"), "description": "Devices no group could place. They receive no enforcement from this feature."}
	schemas["MDMUpdateLatestCohort"] = closedOpenAPIObject([]string{"role", "intent", "intentRevision", "intentSetAt", "resolutionRevision", "accepted", "preview", "groups", "heldDevices", "storedGroups", "error"}, map[string]any{
		"role": role, "groupPriority": priority, "groupName": map[string]any{"type": "string", "description": "Current device group name, omitted if the group was removed or the policy is a role default."}, "intent": nullable(ref("MDMUpdateLatestIntent")), "intentRevision": map[string]any{"type": "integer", "minimum": 0, "description": "The compare-and-set revision of the intent; 0 when none exists."},
		"intentSetAt": nullable(timestamp), "resolutionRevision": integer(0), "accepted": nullable(ref("MDMUpdateLatestResolvedUpdate")), "preview": nullable(ref("MDMUpdateLatestResolution")), "groups": groups, "heldDevices": held, "storedGroups": stored,
		"error": map[string]any{"type": "string", "description": "Set when this cohort's own input could not be resolved; the other cohort is unaffected."},
	})
	catalogue := closedOpenAPIObject([]string{"state", "fetchedAt", "lastErrorCode"}, map[string]any{
		"state": map[string]any{"type": "string", "enum": []string{"current", "unknown", "unavailable"}}, "fetchedAt": nullable(timestamp), "lastErrorCode": nullable(map[string]any{"type": "string"}),
	})
	schemas["MDMUpdateLatestCatalogue"] = catalogue
	schemas["MDMUpdateLatestView"] = closedOpenAPIObject([]string{"schemaVersion", "asOf", "catalogue", "complete", "roles", "maximumDelayDays", "reasonUtf8Bytes", "majorUpgrades"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "asOf": timestamp, "catalogue": ref("MDMUpdateLatestCatalogue"),
		"complete": map[string]any{"type": "boolean", "description": "False when an intent could not be resolved against a current catalogue."},
		"roles":    map[string]any{"type": "array", "items": ref("MDMUpdateLatestCohort")}, "maximumDelayDays": map[string]any{"const": maximumDelayDays}, "reasonUtf8Bytes": map[string]any{"const": reasonBytes},
		"majorUpgrades": map[string]any{"type": "array", "items": mode},
	})
	setMode := map[string]any{"type": "string", "enum": []string{softwareupdate.MajorUpgradesExclude, softwareupdate.MajorUpgradesInclude}, "default": softwareupdate.MajorUpgradesInclude, "description": "Omitted means include: the cohort follows a new major version after the delay. A cohort opts out with exclude."}
	schemas["MDMUpdateLatestSetRequest"] = closedOpenAPIObject([]string{"delayDays", "deadlineTime", "expectedRevision"}, map[string]any{
		"delayDays": integer(0), "deadlineTime": map[string]any{"type": "string"}, "majorUpgrades": setMode, "groupPriority": priority, "expectedRevision": map[string]any{"type": "integer", "minimum": 0, "description": "The intent revision last read (0 when none exists); a stale value is a 409."},
	})
	schemas["MDMUpdateLatestSetResponse"] = closedOpenAPIObject([]string{"schemaVersion", "cohort"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "cohort": ref("MDMUpdateLatestCohort")})
	schemas["MDMUpdateLatestAcknowledgement"] = closedOpenAPIObject([]string{"version", "beforeDeadline", "afterDeadline", "reason"}, map[string]any{
		"version": version, "beforeDeadline": localDeadline, "afterDeadline": localDeadline, "reason": map[string]any{"type": "string", "minLength": 1, "maxLength": reasonBytes, "description": "Non-blank UTF-8, bounded by encoded bytes: at most reasonUtf8Bytes bytes. maxLength is that byte limit used as an upper bound on characters, because a character is at least one byte; a string within maxLength characters can still exceed the byte limit and is refused with a 400. Stored with the accepted target and never written to the audit feed."},
	})
	// No cohort is required, so the object carries no "required" member at all.
	acknowledgementRoles := make(map[string]any, len(softwareupdate.LatestRoles))
	for _, name := range softwareupdate.LatestRoles {
		acknowledgementRoles[name] = nullable(ref("MDMUpdateLatestAcknowledgement"))
	}
	acknowledgements := closedOpenAPIObject(nil, acknowledgementRoles)
	delete(acknowledgements, "required")
	acknowledgements["patternProperties"] = map[string]any{uuidPattern: nullable(ref("MDMUpdateLatestAcknowledgement"))}
	schemas["MDMUpdateLatestResolveRequest"] = closedOpenAPIObject([]string{"acknowledgements"}, map[string]any{"acknowledgements": acknowledgements})
	schemas["MDMUpdateLatestResolveCohort"] = closedOpenAPIObject([]string{"role", "outcome", "intent", "resolution", "groups", "heldDevices", "error"}, map[string]any{
		"role": role, "intent": ref("MDMUpdateLatestIntent"), "resolution": ref("MDMUpdateLatestResolution"), "groups": groups, "heldDevices": held,
		"outcome": map[string]any{"type": "string", "enum": []string{softwareupdate.LatestOutcomeCommitted, softwareupdate.LatestOutcomeRefused}, "description": "committed: this cohort's transaction committed, so what resolution reports is stored (a held, retained, pending or grouped cohort commits without a new target). refused: nothing was stored for this cohort and error says why. Each cohort commits on its own, so a call can commit one and refuse the other; a cohort that committed is never reported by another's refusal."},
		"error":   map[string]any{"type": "string", "description": "Empty when the cohort committed; the closed reason when it was refused."},
	})
	schemas["MDMUpdateLatestResolveResponse"] = closedOpenAPIObject([]string{"schemaVersion", "asOf", "catalogue", "roles"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "asOf": timestamp, "catalogue": ref("MDMUpdateLatestCatalogue"), "roles": map[string]any{"type": "array", "items": ref("MDMUpdateLatestResolveCohort"), "description": "One entry per stored cohort, each with its own outcome. Each cohort is its own transaction, so an actor that loses authority part-way through is a 200 naming the cohorts that committed and the ones refused; if every cohort was refused for lack of authority, the call is a 403."},
	})
	uuidString := map[string]any{"type": "string", "format": "uuid"}
	groupKey := map[string]any{"type": "string", "pattern": `^[0-9]+(\.[0-9]+)*$`, "description": "A stored hardware group's key: its normalized OS version."}
	schemas["MDMUpdateLatestPublication"] = closedOpenAPIObject([]string{"schemaVersion", "role", "groupKey", "linkId", "workloadId", "declarationId", "resolutionRevision", "target", "preview"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "role": role, "groupKey": groupKey,
		"linkId":             map[string]any{"type": "string", "format": "uuid", "description": "The group's link: the workload's only include group, whose members are the stored record's current devices."},
		"workloadId":         map[string]any{"type": "string", "format": "uuid", "description": "The cohort workload that carries this group's enforcement; stable for the group."},
		"declarationId":      map[string]any{"type": "string", "format": "uuid", "description": "The operator-origin enforcement declaration carrying the accepted target. A new accepted target gets a new declaration; it reaches devices only through the cohort publish."},
		"resolutionRevision": map[string]any{"type": "integer", "minimum": 0},
		"target":             ref("MDMUpdateLatestResolvedUpdate"),
		"preview":            map[string]any{"$ref": "#/components/schemas/MDMCohortPreview", "description": "Publish it with POST /api/v1/mdm/cohorts/previews/{previewId}/publish; the deadline continuity floor and its exact acknowledgements apply there unchanged."},
	})
	schemas["MDMUpdateLatestPublicationRequest"] = closedOpenAPIObject([]string{}, map[string]any{})
	schemas["MDMUpdateLatestWithdrawalRequest"] = closedOpenAPIObject([]string{"deviceIds", "expectedResolutionRevision"}, map[string]any{
		"deviceIds":                  map[string]any{"type": "array", "minItems": 1, "maxItems": cohort.Targets, "uniqueItems": true, "items": uuidString, "description": "The exact enrolments to remove from the group record. Each must be in the record, in the cohort now, and report a major version below the group's."},
		"expectedResolutionRevision": map[string]any{"type": "integer", "minimum": 0, "description": "The cohort resolution revision last read; a stale value is a 409."},
	})
	schemas["MDMUpdateLatestWithdrawalResponse"] = closedOpenAPIObject([]string{"schemaVersion", "role", "groupKey", "deviceIds", "resolutionRevision", "vacated"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "role": role, "groupKey": groupKey, "deviceIds": map[string]any{"type": "array", "items": uuidString},
		"resolutionRevision": map[string]any{"type": "integer", "minimum": 1}, "vacated": map[string]any{"type": "boolean", "description": "True when the record has no devices left and is kept as vacated."},
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie; required on GET too."}
	fetchSite := map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}
	fetchMode := map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Exact configured canonical HTTPS console origin."}
	key := map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 128}, "description": "Exactly one visible ASCII value without commas or spaces. Keys are scoped to the signed-in user for browser requests and to the exact credential for bearer requests. While its receipt is retained, a completed call with the same key and body returns the first response unchanged without resolving or adding resolution facts; the same key with a different body is a 409. A call refused before any cohort ran (400, 401, 403, 409) records no resolution fact. A 503 can follow cohorts that already committed, when a transaction outcome could not be confirmed or their receipt could not be stored: retry with the same key, which replays a stored receipt or resolves again. Unconfirmed outcomes are never returned as refused cohorts or saved in a receipt. Receipts are transient replay state retained for the protocol maintenance window; once pruned, the same key resolves again. A client that disconnects mid-call does not stop it: the cohorts and the receipt complete, and a retry replays them."}
	rolePath := map[string]any{"name": "role", "in": "path", "required": true, "schema": role}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	operation := func(summary, description, authority string, parameters []map[string]any, request, response string, extra map[string]string) map[string]any {
		op := map[string]any{"summary": summary, "description": description + " " + authority + " No response is cached.", "security": security, "parameters": parameters,
			"responses": map[string]any{"200": map[string]any{"description": "OK", "content": map[string]any{"application/json": map[string]any{"schema": ref(response)}}, "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}}}}
		if request != "" {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(request)}}}
		}
		codes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"}
		for status, code := range extra {
			codes[status] = code
		}
		addOpenAPIErrorSchemas(op, codes)
		return op
	}
	readHeaders := []map[string]any{csrf, fetchSite, fetchMode}
	writeHeaders := func(withKey bool, extra ...map[string]any) []map[string]any {
		parameters := append([]map[string]any{}, extra...)
		parameters = append(parameters, csrf, origin, fetchSite, fetchMode, map[string]any{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}})
		if withKey {
			parameters = append(parameters, key)
		}
		return parameters
	}
	paths[mdmUpdateLatestPath] = map[string]any{
		"get": operation("Read the enforce-latest intents and what they resolve to", "Returns each cohort's intent, its compare-and-set revision, the target already accepted, and a preview of what the intent resolves to against the current update catalogue. Read-only: nothing is stored or sent. No body, query, Content-Type or Idempotency-Key.",
			"Requires the operations.read capability.", readHeaders, "", "MDMUpdateLatestView", nil),
	}
	paths[mdmUpdateLatestRolePath] = map[string]any{
		"put": operation("Set a cohort's enforce-latest intent", "Replaces the cohort's delay, device-local deadline time and major-upgrade mode under optimistic concurrency on expectedRevision, and records one audit event when anything changed. A group scope takes groupPriority; role defaults omit it. Stores no target and publishes nothing. Idempotency-Key is rejected; the revision makes a repeat harmless. A delay beyond the limit, a malformed time, an unknown mode or scope is a 400; a stale revision or missing device group is a 409.",
			"Requires the operations.create capability on a fresh session.", writeHeaders(false, rolePath), "MDMUpdateLatestSetRequest", "MDMUpdateLatestSetResponse", map[string]string{"409": "invalid-state"}),
	}
	groupPath := map[string]any{"name": "groupKey", "in": "path", "required": true, "schema": groupKey}
	paths[mdmUpdateLatestPublicationPath] = map[string]any{
		"post": operation("Prepare a stored enforce-latest group for publication", "Saves the stored group record's accepted target as an operator-origin enforcement declaration (reused when unchanged) and returns a cohort preview of the group's one update workload, which includes only the group's link. Stored members must still match the winning group or the default role. Publishes nothing: the owner publishes the preview through the cohort publish route. A group with no stored record (provisional) or a held record is a 409; so is a cohort with no intent. The body is an empty object; Idempotency-Key is rejected.",
			"Requires the operations.create capability on a fresh session.", writeHeaders(false, rolePath, groupPath), "MDMUpdateLatestPublicationRequest", "MDMUpdateLatestPublication", map[string]string{"409": "invalid-state"}),
	}
	paths[mdmUpdateLatestWithdrawalPath] = map[string]any{
		"post": operation("Withdraw a stored group's enforcement from devices on a lower major", "Exclude mode only: removes the named devices from the stored group record, records one mdm.update-latest.major-withdrawn audit event, and advances the cohort resolution revision. Each device must be in the record, in the cohort now, and report a major version below the group's; otherwise nothing changes and the call is a 409, as is a stale expectedResolutionRevision or a cohort that includes major upgrades. Nothing is sent to a device here: the next prepared preview shows the withdrawal and the cohort publish applies it. Idempotency-Key is rejected.",
			"Requires the operations.create capability on a fresh session and a live Owner or Admin.", writeHeaders(false, rolePath, groupPath), "MDMUpdateLatestWithdrawalRequest", "MDMUpdateLatestWithdrawalResponse", map[string]string{"409": "invalid-state"}),
	}
	paths[mdmUpdateLatestResolvePath] = map[string]any{
		"post": operation("Re-resolve every enforce-latest intent against the current catalogue", "Resolves each stored cohort independently and stores each resolved target as the cohort's accepted target. A cohort whose target would extend an existing deadline is held on its prior target and reports the exact hold; an acknowledgement of exactly that version and deadline pair, with a reason, releases it and records the existing acknowledgement fact. Each successfully evaluated cohort also records its scope, stored resolution revision and whether it changed; a refused cohort creates no resolution fact. A cohort whose devices need several enforcements is reported grouped and each hardware group's resolution, hold and acknowledged extension is stored as that group's own target, so its deadline stays fixed across later runs. Nothing is published to a device: publication stays with the cohort publish routes. 409 when the catalogue is not current, the device list is partial, or the Idempotency-Key was used for a different request.",
			"Requires operations.create in a live browser session or a full-access Owner or Admin agent credential; an acknowledgement additionally requires a live Owner or Admin.", writeHeaders(true), "MDMUpdateLatestResolveRequest", "MDMUpdateLatestResolveResponse", map[string]string{"409": "invalid-state"}),
	}
}
