package httpapi

import (
	"maps"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

// addThirdPartyPatcherOpenAPI documents Settings > Third-Party-Patcher: the
// versioned profile's catalogue, revisions, preview and publications.
func addThirdPartyPatcherOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	number := map[string]any{"type": "integer", "minimum": 0}
	flag := map[string]any{"type": "boolean"}
	stamp := map[string]any{"type": "string", "format": "date-time"}
	value := map[string]any{"oneOf": []map[string]any{{"type": "boolean"}, {"type": "integer"}, {"type": "string"}}}
	list := func(item map[string]any) map[string]any { return map[string]any{"type": "array", "items": item} }
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }

	schemas["ThirdPartyPatcherTitleV1"] = closedOpenAPIObject([]string{"label", "managedBy", "install", "delayDays"}, map[string]any{
		"label":     map[string]any{"type": "string", "pattern": "^[a-z0-9][a-z0-9_.-]*$", "maxLength": 64},
		"managedBy": map[string]any{"type": "string", "enum": []string{"patcher", "other"}, "description": "other tells the patcher to leave the title alone."},
		"install":   map[string]any{"type": "string", "enum": []string{"update", "require", "offer", ""}, "description": "What the patcher does with a title it owns; empty for other."},
		"delayDays": map[string]any{"type": []string{"integer", "null"}, "minimum": 0, "maximum": 90},
	})
	schemas["ThirdPartyPatcherSettingsV1"] = closedOpenAPIObject([]string{"preset", "openWork", "titles", "values", "notifierProfile", "availableSoftwareAccess"}, map[string]any{
		"preset":                  map[string]any{"const": "patch-selected-titles"},
		"openWork":                map[string]any{"type": "string", "enum": []string{"preserve", "ask", "close"}, "description": "What is promised about open apps; checked against the values before a publication."},
		"titles":                  map[string]any{"type": "array", "maxItems": 200, "items": ref("ThirdPartyPatcherTitleV1")},
		"values":                  map[string]any{"type": "object", "additionalProperties": value, "description": "One member per applicable control. A missing applicable control takes its preset."},
		"notifierProfile":         flag,
		"availableSoftwareAccess": flag,
	})
	schemas["ThirdPartyPatcherIssueV1"] = closedOpenAPIObject([]string{"code", "severity", "field", "message"}, map[string]any{
		"code":     text,
		"severity": map[string]any{"type": "string", "enum": []string{"invalid", "blocking", "note"}, "description": "invalid cannot be saved, blocking cannot be published, note explains an effect."},
		"field":    text, "message": text,
	})
	schemas["ThirdPartyPatcherProfileV1"] = closedOpenAPIObject([]string{"payload", "identifier", "payloadType", "included", "applies", "access", "sha256", "properties"}, map[string]any{
		"payload":    map[string]any{"type": "string", "enum": []string{"preferences", "notifications", "available-software-access"}},
		"identifier": text, "payloadType": text, "included": flag,
		"applies": map[string]any{"type": "string", "description": "When the payload applies."},
		"access":  list(text),
		"sha256":  map[string]any{"type": "string", "description": "Digest of the profile bytes; empty when not included."},
		"properties": list(closedOpenAPIObject([]string{"key", "type", "value", "source"}, map[string]any{
			"key": text, "type": text, "value": map[string]any{}, "source": map[string]any{"type": "string", "enum": []string{"control", "titles", "fixed"}},
		})),
	})
	schemas["ThirdPartyPatcherPreviewV1"] = closedOpenAPIObject([]string{"release", "settings", "issues", "rendered"}, map[string]any{
		"release":  text,
		"settings": map[string]any{"oneOf": []map[string]any{ref("ThirdPartyPatcherSettingsV1"), {"type": "null"}}},
		"issues":   list(ref("ThirdPartyPatcherIssueV1")),
		"rendered": map[string]any{"oneOf": []map[string]any{{"type": "null"}, closedOpenAPIObject([]string{"profiles", "omissions", "managedLabels"}, map[string]any{
			"profiles":      list(ref("ThirdPartyPatcherProfileV1")),
			"omissions":     list(closedOpenAPIObject([]string{"key", "reason"}, map[string]any{"key": text, "reason": text})),
			"managedLabels": list(text),
		})}},
	})
	summary := map[string]any{"revision": number, "release": text, "savedAt": stamp, "savedBy": text}
	schemas["ThirdPartyPatcherRevisionSummaryV1"] = closedOpenAPIObject([]string{"revision", "release", "savedAt", "savedBy"}, summary)
	schemas["ThirdPartyPatcherRevisionV1"] = closedOpenAPIObject([]string{"revision", "release", "savedAt", "savedBy", "preview"}, map[string]any{
		"revision": number, "release": text, "savedAt": stamp, "savedBy": text, "preview": ref("ThirdPartyPatcherPreviewV1"),
	})
	schemas["ThirdPartyPatcherPublicationV1"] = closedOpenAPIObject([]string{"publication", "revision", "release", "publishedAt", "publishedBy", "preferencesSha256", "notificationsSha256", "accessSha256"}, map[string]any{
		"publication": number, "revision": number, "release": text, "publishedAt": stamp, "publishedBy": text,
		"preferencesSha256": text, "notificationsSha256": text, "accessSha256": text,
	})
	choice := closedOpenAPIObject([]string{"value", "label"}, map[string]any{"value": value, "label": text})
	condition := closedOpenAPIObject([]string{"key", "value", "not"}, map[string]any{"key": text, "value": value, "not": flag})
	nullableNumber := map[string]any{"type": []string{"integer", "null"}}
	schemas["ThirdPartyPatcherControlV1"] = closedOpenAPIObject([]string{"key", "group", "label", "help", "kind", "minimum", "maximum", "unit", "choices", "format", "preset", "when", "whenUnmet"}, map[string]any{
		"key": text, "group": text, "label": text, "help": text,
		"kind":    map[string]any{"type": "string", "enum": []string{"boolean", "integer", "choice", "text"}},
		"minimum": nullableNumber, "maximum": nullableNumber, "unit": text,
		"choices": list(choice), "format": text, "preset": value,
		"when":      map[string]any{"type": "array", "items": condition, "description": "Every condition must hold for the control to apply. @offers is that a title is offered in Available Software."},
		"whenUnmet": text,
	})
	schemas["ThirdPartyPatcherReleaseV1"] = closedOpenAPIObject([]string{"tag", "revision", "packageSha256", "controls", "keys", "preset"}, map[string]any{
		"tag": text, "revision": text, "packageSha256": text,
		"controls": list(ref("ThirdPartyPatcherControlV1")),
		"keys": list(closedOpenAPIObject([]string{"key", "disposition", "reason", "type", "manifestDefault", "sourceDefault"}, map[string]any{
			"key": text, "disposition": map[string]any{"type": "string", "enum": []string{"control", "titles", "fixed", "excluded"}},
			"reason": text, "type": text, "manifestDefault": map[string]any{}, "sourceDefault": text,
		})),
		"preset": ref("ThirdPartyPatcherSettingsV1"),
	})
	schemas["ThirdPartyPatcherViewV1"] = closedOpenAPIObject([]string{"groups", "releases", "defaultRelease", "maximumTitles", "revisions", "revisionsTruncated", "publications", "saveAvailable", "publicationAvailable"}, map[string]any{
		"groups":   list(closedOpenAPIObject([]string{"id", "label"}, map[string]any{"id": text, "label": text})),
		"releases": list(ref("ThirdPartyPatcherReleaseV1")), "defaultRelease": text, "maximumTitles": number,
		"revisions": list(ref("ThirdPartyPatcherRevisionSummaryV1")), "revisionsTruncated": flag,
		"publications":         list(ref("ThirdPartyPatcherPublicationV1")),
		"saveAvailable":        map[string]any{"type": "boolean", "description": "Whether a save by the reading browser session would pass its authority check now. A save checks it again."},
		"publicationAvailable": map[string]any{"type": "boolean", "description": "Whether a publication by the reading browser session would pass its authority check now. A publication checks it again."},
	})
	schemas["ThirdPartyPatcherRefusalV1"] = map[string]any{"type": "object", "required": []string{"error", "issues"}, "properties": map[string]any{"error": text, "issues": list(ref("ThirdPartyPatcherIssueV1"))}}

	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	read := []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text, "description": "Must exactly match the paired CSRF cookie"},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	write := append(append([]map[string]any{}, read...), map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}})
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	answer := func(status, description, schema string, extra map[string]any) map[string]any {
		responses := map[string]any{
			status: map[string]any{"description": description, "content": content(ref(schema))},
			"400":  map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service unavailable"},
		}
		for code, response := range extra {
			responses[code] = response
		}
		return responses
	}
	body := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"required": true, "content": content(closedOpenAPIObject(required, properties))}
	}
	refused := map[string]any{"description": "invalid-settings, with the issues that refused it", "content": content(ref("ThirdPartyPatcherRefusalV1"))}
	conflict := map[string]any{"description": "invalid-state: the profile changed since it was read"}
	missing := map[string]any{"description": "No such revision"}
	previewed := map[string]any{"type": "string", "pattern": "^([0-9a-f]{64})?$", "description": "The profile's sha256 in the preview the caller read; empty when it was not included."}
	const base = "/api/v1/settings/third-party-patcher"
	paths[base] = map[string]any{"get": map[string]any{
		"summary":     "Read the Third-Party-Patcher profile's catalogue and history",
		"description": "The reviewed releases with every upstream preference mapped to a control, a fixed value or an exclusion with its reason, the preset, and the saved revisions and publications, newest first. Requires operations.read.",
		"security":    security, "parameters": read, "responses": answer("200", "Catalogue and history", "ThirdPartyPatcherViewV1", nil),
	}}
	paths[base+"/revisions/{revision}"] = map[string]any{"get": map[string]any{
		"summary":     "Read one saved revision with its rendered preview",
		"description": "Requires operations.read.",
		"security":    security,
		"parameters":  append(append([]map[string]any{}, read...), map[string]any{"name": "revision", "in": "path", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}),
		"responses":   answer("200", "The revision", "ThirdPartyPatcherRevisionV1", map[string]any{"404": missing}),
	}}
	paths[base+"/preview"] = map[string]any{"post": map[string]any{
		"summary":     "Preview settings without saving them",
		"description": "Returns what the settings would deliver, the omissions and every issue. Stores nothing. Requires operations.read.",
		"security":    security, "parameters": write,
		"requestBody": body([]string{"release", "settings"}, map[string]any{"release": text, "settings": ref("ThirdPartyPatcherSettingsV1")}),
		"responses":   answer("200", "The preview", "ThirdPartyPatcherPreviewV1", nil),
	}}
	aapRelease := map[string]any{"type": "string", "const": thirdpartypatcher.AppAutoPatchPreviewRelease}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	uuidText := map[string]any{"type": "string", "format": "uuid"}
	scope := closedOpenAPIObject([]string{"groupId", "revision", "asOf", "macs"}, map[string]any{
		"groupId": uuidText, "revision": map[string]any{"type": "integer", "minimum": 1}, "asOf": stamp,
		"macs": list(closedOpenAPIObject([]string{"enrolmentId", "deviceName"}, map[string]any{
			"enrolmentId": uuidText, "deviceName": text,
		})),
	})
	limits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		panic(err)
	}
	schemas["AppAutoPatchSettingsV1"] = closedOpenAPIObject([]string{}, map[string]any{
		"deferralMinutes":    map[string]any{"type": "integer", "minimum": 1, "maximum": limits.DeferralMinutes, "description": "The longest deferral a user can choose. The menu offers this length and the default lengths (60, 120 and 240 minutes) below it. Absent keeps App Auto-Patch's default menu."},
		"deadlineDays":       map[string]any{"type": "integer", "minimum": 1, "maximum": limits.DeadlineDays, "description": "Days into the patch cycle after which updates install whatever the user chose. Setting it makes patch cycles weekly. Absent sets no deadline."},
		"notifications":      map[string]any{"type": "boolean", "description": "Whether App Auto-Patch announces available updates and background passes. Absent keeps its default, which is to announce them."},
		"updateWithoutLogin": map[string]any{"type": "boolean", "default": false, "description": "Let App Auto-Patch's helper update closed apps even when nobody is signed in. False or absent keeps scheduling in the app."},
	})
	schemas["AppAutoPatchPreviewV1"] = closedOpenAPIObject([]string{"release", "installerSha256", "contentSha256", "ignoreExternalDrives", "settings", "preferences", "scope", "titles", "replacementNotice", "approvals", "titlePreferencesSha256"}, map[string]any{
		"approvals":              list(map[string]any{"type": "string", "description": "What the profile also approves on the Mac, in plain words. The approvals arrive with the preferences, before App Auto-Patch, and are removed with them. Show them before recording an assignment."}),
		"titlePreferencesSha256": map[string]any{"type": "string", "pattern": "^([0-9a-f]{64})?$", "description": "The preferences that let the reviewed title be updated, sent once App Auto-Patch is installed. Empty when the selection has no reviewed definition files: then no title is updated."},
		"replacementNotice":      map[string]any{"type": "string", "description": "What installing does to an older script-based version (3.x) on the Mac. Show it before recording an assignment."},
		"release":                aapRelease, "installerSha256": digest, "contentSha256": digest, "ignoreExternalDrives": flag, "settings": ref("AppAutoPatchSettingsV1"),
		"preferences": closedOpenAPIObject([]string{"domain", "identifier", "sha256"}, map[string]any{
			"domain": text, "identifier": text, "sha256": digest,
		}),
		"scope": map[string]any{"oneOf": []map[string]any{scope, {"type": "null"}}},
		"titles": list(closedOpenAPIObject([]string{"itemId", "displayName", "patcherLabel", "targetBundleIdentifier", "publisherTeamId", "install"}, map[string]any{
			"itemId": uuidText, "displayName": text, "patcherLabel": text, "targetBundleIdentifier": text, "publisherTeamId": text, "install": map[string]any{"type": "string", "const": thirdpartypatcher.InstallUpdate},
		})),
	})
	paths[base+"/app-auto-patch/preview"] = map[string]any{"post": map[string]any{
		"summary":     "Preview App Auto-Patch preferences and target Macs",
		"description": "Returns separate digests for the pinned installer, the in-memory preferences profile and the complete preview content. The preferences profile ignores all titles and reaches a Mac first; titlePreferencesSha256 identifies the one that later lets the reviewed title be updated where its app is installed. The contentSha256 digest covers the release, installer, both profiles, replacementNotice and checked title bindings including install modes. Installing removes an older script-based version (3.x), which the app inventory does not show. The rollout holds a Mac whose background task status lists it; replacementNotice says so, and an assignment reviewed against different content needs a new review, and nothing new is sent under it until then. Both profiles also approve App Auto-Patch on the Mac, as approvals lists. It excludes display names, selection order and target scope. An optional device group previews active Mac enrolments in its current revision. The preview grants no delivery authority and does not establish eligibility. Nothing is saved, published or applied. Selected titles must still match their catalogue labels. Update-only bindings are returned in request order. Requires operations.read, plus fleet.read for titles or groups and device-groups.read for groups. Browser requests use the session and same-origin headers. Admitted agent credentials omit them.",
		"security":    security, "parameters": write,
		"requestBody": body([]string{"release", "ignoreExternalDrives"}, map[string]any{"release": aapRelease, "ignoreExternalDrives": flag, "settings": ref("AppAutoPatchSettingsV1"), "groupId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
			"titles": list(closedOpenAPIObject([]string{"itemId", "patcherLabel"}, map[string]any{"itemId": uuidText, "patcherLabel": text})),
		}),
		"responses": answer("200", "The preferences and target preview", "AppAutoPatchPreviewV1", map[string]any{"404": map[string]any{"description": "No such target group"}, "422": refused}),
	}}
	targetKind := map[string]any{"type": "string", "enum": []string{"group", "enrolment"}}
	errorDomains := []any{nil}
	for _, domain := range command.HostedInstallErrorDomains() {
		errorDomains = append(errorDomains, domain)
	}
	macRequired := []string{"enrolmentId", "deviceName", "state", "contentSha256", "rolloutState", "rolloutReason", "rolloutFailure", "observedInstallation", "installedBuild", "patcherLeftBehind", "definitionFiles", "definitionFilesObservedAt", "definitionFilesCurrent"}
	macProperties := map[string]any{
		"enrolmentId": uuidText, "deviceName": text, "state": text, "contentSha256": text,
		"rolloutState":  map[string]any{"type": "string", "enum": []string{"", "held", "unassigned", "eligible", "withdrawal-pending", "withdrawn"}},
		"rolloutReason": text, "observedInstallation": map[string]any{"type": "string", "enum": []string{"", "unknown", "absent", "managed", "independent"}}, "installedBuild": text,
		"rolloutFailure": map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"domain", "code", "reason", "at"}, map[string]any{
			"domain": map[string]any{"type": []string{"string", "null"}, "enum": errorDomains},
			"code":   map[string]any{"type": []string{"string", "null"}, "pattern": `^-?[0-9]+$`}, "reason": text,
			"at": map[string]any{"type": "string", "format": "date-time"},
		}), map[string]any{"type": "null"}}, "description": "The Mac's last answer when it refused the install that rolloutReason names as failed, or null when it refused none. domain is a known Apple error domain, or other for any other one, and code is the Mac's number. Both are null when the Mac named no error. reason is the server's own sentence, so none of the Mac's own text is included. at is when the server received the answer."},
		"patcherLeftBehind":         flag,
		"definitionFiles":           map[string]any{"type": "string", "enum": []string{"", thirdpartypatcher.DefinitionFilesUnreported, thirdpartypatcher.DefinitionFilesIncomplete, thirdpartypatcher.DefinitionFilesDifferent, thirdpartypatcher.DefinitionFilesHelperPending, thirdpartypatcher.DefinitionFilesInstalled}},
		"definitionFilesObservedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "definitionFilesCurrent": flag,
	}
	schemas["AppAutoPatchAssignmentsV1"] = closedOpenAPIObject([]string{"optedIn", "assignments", "macs", "truncated"}, map[string]any{
		"optedIn": flag, "truncated": flag,
		"assignments": list(closedOpenAPIObject([]string{"id", "targetKind", "targetId", "name", "effect", "publicationPolicy", "contentSha256", "needsReview", "settings", "deliveryReady", "activeMacs"}, map[string]any{
			"id": uuidText, "targetKind": targetKind, "targetId": uuidText, "name": text, "effect": text, "publicationPolicy": text, "contentSha256": text, "needsReview": flag, "settings": ref("AppAutoPatchSettingsV1"), "deliveryReady": flag, "activeMacs": map[string]any{"type": "integer", "minimum": 0},
		})),
		"macs": list(closedOpenAPIObject(macRequired, macProperties)),
	})
	schemas["AppAutoPatchAssignmentChangeV1"] = closedOpenAPIObject([]string{"id"}, map[string]any{"id": uuidText})
	statusProperties := maps.Clone(macProperties)
	statusProperties["installedRelease"] = map[string]any{"type": "string", "description": "The reviewed release when installedBuild is its build, otherwise empty."}
	statusProperties["titles"] = list(closedOpenAPIObject([]string{"itemId", "displayName", "state", "publisherChange"}, map[string]any{
		"itemId": uuidText, "displayName": text, "state": map[string]any{"type": "string", "enum": []string{"reserved", "active", "stopping"}},
		"publisherChange": map[string]any{"type": []string{"string", "null"}, "description": "Says that another team signed the installed app than the reviewed definition expects, with both teams and what to do. App Auto-Patch does not update such an app. Null when that is not so, or when the Mac has given no reading of the signature in the last hour."},
	}))
	statusProperties["lastReportAt"] = map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	schemas["AppAutoPatchDeviceV1"] = closedOpenAPIObject(append(slices.Clone(macRequired), "installedRelease", "titles", "lastReportAt"), statusProperties)
	paths["/api/v1/mdm/enrolments/{enrolmentId}/app-auto-patch"] = map[string]any{"get": map[string]any{
		"summary":     "Read App Auto-Patch on one Mac",
		"description": "Requires fleet.read. The Mac's own row of the App Auto-Patch assignments, with the titles App Auto-Patch holds there now. A title is reserved before it starts, active while App Auto-Patch may update it, and stopping until the Mac has gone back to ignoring it. lastReportAt is when the Mac's agent last read App Auto-Patch's state for one of those titles, however long ago, and null when it has not. An empty rolloutState, observedInstallation or installedBuild means nothing is known yet. No assignment or group is named, and nothing is asked of the Mac.",
		"security":    security,
		"parameters":  append(append([]map[string]any{}, read...), map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": uuidText}),
		"responses":   answer("200", "App Auto-Patch on the Mac", "AppAutoPatchDeviceV1", map[string]any{"404": map[string]any{"description": "No such current Mac enrolment"}}),
	}}
	paths[base+"/app-auto-patch/assignments"] = map[string]any{
		"get": map[string]any{"summary": "Resolve current App Auto-Patch assignments", "description": "Requires operations.read, fleet.read and device-groups.read. Exclusions win. The Mac list can be truncated. Assigned means matching consent. deliveryReady means the reviewed definition files are published from an approved package. activeMacs counts the target's Macs in the Mac list, so it is a lower bound when that list is truncated. rolloutState and rolloutReason are the rollout's last decision for the Mac's current enrolment, empty before its first visit. They are not device evidence. A Mac that no assignment covers has the state unassigned: it stays listed while its withdrawal runs and for 30 days after it completed. installedBuild is the patcher build in the Mac's latest usable app inventory. rolloutReason script-installation means the Mac's background task status lists the 3.x script's scheduler, so nothing is sent; a Mac that has not reported its background tasks is not held for this. patcherLeftBehind means BrewMDM sent App Auto-Patch to the Mac earlier, the latest app inventory still shows it and BrewMDM keeps no preferences there, so it can update every app it finds. Such a Mac stays listed until the app is gone or BrewMDM manages it again. BrewMDM does not remove it. rolloutReason review-required means an assignment that covers the Mac needs a new review: nothing new is sent, and what the Mac already has stays. rolloutReason package-not-approved means the assignment was recorded before its packages were approved: the Mac keeps the ignore-all preferences and any patcher, and nothing new is sent until it is recorded again. rolloutReason os-below-minimum or os-inventory-unavailable means the reviewed installer names a macOS minimum that the Mac does not meet or has not reported: the installer is sent once it does. rolloutReason definitions-install-failed, installer-install-failed or installer-not-seen means the last attempt that the Mac answered failed, and stays while the server sends it again: the Mac refused it, or accepted App Auto-Patch and no app inventory showed it. definitions-attempts-exhausted or installer-attempts-exhausted means nothing more is sent under this assignment; recording it again gives the Mac new attempts. rolloutFailure then carries the Mac's refusal, whose domain and code are null when the Mac named no error. It is null when the Mac refused nothing, as for an accepted App Auto-Patch that no app inventory showed. definitionFiles is what the Mac's own latest reading shows for the reviewed files last sent to it, empty before a package is sent. Only the reviewed locations are read, so other files are never reported. definitionFilesCurrent is false once a reading is over an hour old, and an old reading cannot admit the patcher.", "security": security, "parameters": read, "responses": answer("200", "Live assignments and effective scope", "AppAutoPatchAssignmentsV1", nil)},
		"post": map[string]any{"summary": "Record, replace or withdraw an App Auto-Patch assignment", "description": "Requires governance.mutate plus operations.read, fleet.read and device-groups.read. Provide expectedId to replace or withdraw the current assignment. Include requires the preview content digest and review inputs without a group. Defaults to fixed. Following does not authorise installer or title changes. Exclude and withdraw take no review or policy. The request itself sends nothing. While rollout is on, the server then sends each eligible Mac the ignore-all preferences once they apply the reviewed definition files, and once the Mac's own recent reading confirms those files the patcher. The reviewed title starts last, once the Mac's app inventory shows the reviewed patcher and the title has an active approved version. When consent ends, or another route delivers the title, the server first returns the Mac to the ignore-all preferences. After consent ends it then removes the preferences and records that the Mac's profile list no longer shows them. If the patcher was sent, the preferences stay until the Mac's app inventory no longer reports it; the server does not uninstall it.", "security": security, "parameters": write,
			"requestBody": body([]string{"targetKind", "targetId", "effect"}, map[string]any{"targetKind": targetKind, "targetId": uuidText, "expectedId": uuidText, "effect": map[string]any{"type": "string", "enum": []string{"include", "exclude", "withdraw"}}, "publicationPolicy": map[string]any{"type": "string", "enum": []string{"fixed", "follow-published"}}, "contentSha256": digest, "review": closedOpenAPIObject([]string{"release", "ignoreExternalDrives"}, map[string]any{"release": aapRelease, "ignoreExternalDrives": flag, "settings": ref("AppAutoPatchSettingsV1"), "titles": list(closedOpenAPIObject([]string{"itemId", "patcherLabel"}, map[string]any{"itemId": uuidText, "patcherLabel": text}))})}),
			"responses":   answer("200", "New or withdrawn assignment identifier", "AppAutoPatchAssignmentChangeV1", map[string]any{"404": map[string]any{"description": "No such target"}, "409": map[string]any{"description": "Assignment or reviewed content changed"}, "422": refused})},
	}
	paths[base+"/revisions"] = map[string]any{"post": map[string]any{
		"summary":     "Save a revision",
		"description": "Appends a revision when expectedRevision is the latest (0 before the first). Delivers nothing. Requires operations.create. A browser uses its active credential or identity with the normal CSRF and same-origin checks. An issuer's admitted agent credential carries no browser state, and the draft records its exact use instead. An Idempotency-Key is refused; a replay with the old revision is a 409.",
		"security":    security, "parameters": write,
		"requestBody": body([]string{"release", "settings", "expectedRevision"}, map[string]any{"release": text, "settings": ref("ThirdPartyPatcherSettingsV1"), "expectedRevision": number}),
		"responses":   answer("201", "The revision as stored", "ThirdPartyPatcherRevisionV1", map[string]any{"409": conflict, "422": refused}),
	}}
	paths[base+"/publications"] = map[string]any{"post": map[string]any{
		"summary":     "Publish a saved revision",
		"description": "Renders the revision and appends the exact profile bytes as the current publication, when expectedPublication is the latest (0 before the first) and the three digests are those of the preview the caller read. An earlier revision is rendered again, so its bytes can differ from an earlier publication's. A blocking issue refuses it and the last publication stands. Publishing delivers nothing. Requires governance.mutate. A browser uses its live session on an active credential (native for an Owner) or an active identity under OIDC session authority, with same-origin and CSRF headers. Where an issuer's agent credential is admitted, omit browser cookies and headers; the publication records its exact credential use instead of a browser session. An Idempotency-Key is refused, and publishing the current revision again returns 409.",
		"security":    security, "parameters": write,
		"requestBody": body([]string{"revision", "expectedPublication", "preferencesSha256", "notificationsSha256", "accessSha256"}, map[string]any{
			"revision": map[string]any{"type": "integer", "minimum": 1}, "expectedPublication": number,
			"preferencesSha256": previewed, "notificationsSha256": previewed, "accessSha256": previewed,
		}),
		"responses": answer("201", "The publication", "ThirdPartyPatcherPublicationV1", map[string]any{"404": missing, "409": map[string]any{"description": "invalid-state: the profile changed since it was read; preview-changed: this server renders the revision differently from the preview that was read"}, "422": refused}),
	}}
}
