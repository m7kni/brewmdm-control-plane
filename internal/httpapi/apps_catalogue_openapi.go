package httpapi

import (
	"sort"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

func addAppsCatalogueOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	paths := make(map[string]any)
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	nullable := func(value any) map[string]any {
		return map[string]any{"oneOf": []any{value, map[string]any{"type": "null"}}}
	}
	object := func(properties map[string]any) map[string]any {
		keys := make([]string, 0, len(properties))
		for key := range properties {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		return closedOpenAPIObject(keys, properties)
	}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	text := map[string]any{"type": "string", "minLength": 1}
	id := map[string]any{"type": "string", "format": "uuid"}
	count := map[string]any{"type": "integer", "format": "int32", "minimum": 0, "maximum": 2147483647}
	pageNumber := map[string]any{"type": "integer", "format": "int32", "minimum": 0, "maximum": 2147483647}
	attempt := object(map[string]any{"outcome": enum("recorded", "unavailable"), "at": timestamp})
	finite := object(map[string]any{"kind": map[string]any{"const": "finite"}, "availableCount": nullable(count), "totalCount": nullable(count), "retiredCount": nullable(count)})
	unlimited := object(map[string]any{"kind": map[string]any{"const": "unlimited"}})
	row := object(map[string]any{
		"adamId": text, "pricingParam": text,
		"bundleIdentifier": nullable(text),
		"productType":      nullable(text),
		"deviceAssignable": nullable(map[string]any{"type": "boolean"}), "revocable": nullable(map[string]any{"type": "boolean"}),
		"supportedPlatforms": nullable(map[string]any{"type": "array", "items": text}),
		"iosQualified":       map[string]any{"type": "boolean", "description": "True only for an explicit App product type reporting iOS; never inferred."},
		"assignedCount":      nullable(count),
		"licences":           map[string]any{"oneOf": []any{finite, unlimited}, "description": "Finite counts are null when unreported, never zero; unlimited carries no counts."},
	})
	source := object(map[string]any{"libraryUid": text, "selection": enum("finite", "unlimited"), "pageIndex": pageNumber, "nextPageIndex": nullable(pageNumber), "totalPages": pageNumber, "size": pageNumber, "versionId": text})
	snapshot := object(map[string]any{"observationId": id, "recordedAt": timestamp, "source": source, "rows": map[string]any{"type": "array", "items": row}})
	asset := object(map[string]any{"coverage": enum("missing", "partial", "complete"), "latestAttempt": nullable(attempt), "snapshot": nullable(snapshot)})
	metadata := object(map[string]any{"coverage": map[string]any{"const": "missing"}, "latestAttempt": map[string]any{"type": "null"}, "snapshot": map[string]any{"type": "null"}})
	library := closedOpenAPIObject([]string{"unitId", "asset", "metadata"}, map[string]any{"unitId": id, "displayName": text, "asset": asset, "metadata": metadata})
	iosApp := object(map[string]any{"id": id, "identifier": text, "displayName": nullable(text), "source": enum("app-store", "custom"), "appStoreId": nullable(text), "bundleId": nullable(text)})
	schemas["AppsCatalogueRead"] = object(map[string]any{
		"status": enum("registered", "no-library"), "asOf": timestamp,
		"libraries": map[string]any{"type": "array", "items": library},
		"iosApps":   map[string]any{"type": "array", "items": iosApp, "description": "Authored App Store and manifest-backed app declarations assigned to active iPhone or iPad enrolments, independent of Apps and Books registration. No manifest URL, configuration or credentials."},
	})
	responses := map[string]any{"200": map[string]any{"description": "Authorized non-authorizing local observation", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsCatalogueRead"}}}}}
	for code, description := range map[string]string{"400": "Invalid request", "401": "Unauthorized", "403": "Forbidden", "503": "Storage unavailable or bounded response exceeded"} {
		responses[code] = map[string]any{"description": description}
	}
	operation := map[string]any{
		"summary":     "Read the iOS apps catalogue and recorded Apps and Books licence observations",
		"description": "FleetRead reauthorized in one read-only repeatable-read snapshot. Authored apps and local recorded observations only; no Apple call, freshness threshold, availability, reservation or installation authority. Asset and metadata observations are separate. No observation is coverage missing with a null snapshot, never an empty success. One recorded Get Assets page is partial. A failed refresh keeps the retained snapshot and its recordedAt and marks only the latest attempt unavailable. No body, query, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No token, mdmInfo or upstream body.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}},
		"responses":   responses,
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[appsCataloguePath] = map[string]any{"get": operation}
	addBrowserSessionPaths(document, paths)
}

func addAppsBooksLocationSetupOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string", "minLength": 1}
	contentToken := map[string]any{"type": "string", "minLength": 1, "writeOnly": true}
	if maxLength, err := appsbooks.LocationTokenLimit(); err == nil {
		contentToken["maxLength"] = maxLength
	}
	schemas["AppsBooksLocationPreviewRequest"] = closedOpenAPIObject([]string{"preview", "contentToken"}, map[string]any{
		"preview":      map[string]any{"type": "boolean", "const": true},
		"contentToken": contentToken,
	})
	schemas["AppsBooksLocationPreview"] = closedOpenAPIObject([]string{"libraryUid", "locationName", "expiresAt"}, map[string]any{
		"libraryUid":   text,
		"locationName": text,
		"expiresAt":    map[string]any{"type": "string", "format": "date-time"},
	})
	setupRequest := closedOpenAPIObject([]string{"contentToken", "confirmExclusiveLocation"}, map[string]any{
		"expectedLibraryUid":       map[string]any{"type": "string", "minLength": 1, "maxLength": appsbooks.LibraryUIDMaxLength, "pattern": "^[A-Za-z0-9_-]+$", "description": "Optional match against a preview. Required when recovering a selected incomplete location; Apple remains the source of the identifier."},
		"displayName":              map[string]any{"type": "string", "description": "Local display name. When omitted or blank, defaults to Apple's location name."},
		"contentToken":             contentToken,
		"confirmExclusiveLocation": map[string]any{"type": "boolean", "const": true},
		"recoverIncomplete":        map[string]any{"type": "boolean", "description": "When true, an Owner or Admin can use a fresh browser session or a live agent credential to recover a pending registration with a replacement token for the same library."},
	})
	setupRequest["if"] = map[string]any{
		"required":   []string{"recoverIncomplete"},
		"properties": map[string]any{"recoverIncomplete": map[string]any{"const": true}},
	}
	setupRequest["then"] = map[string]any{"required": []string{"expectedLibraryUid"}}
	schemas["AppsBooksLocationSetupRequest"] = setupRequest
	schemas["AppsBooksLocationSetupReceipt"] = closedOpenAPIObject([]string{"unitId", "libraryUid", "assetRefresh"}, map[string]any{
		"unitId":       map[string]any{"type": "string", "format": "uuid"},
		"libraryUid":   text,
		"assetRefresh": map[string]any{"type": "string", "enum": []string{"recorded", "pending"}},
	})
	operation := map[string]any{
		"summary":     "Set up a dedicated Apple Apps and Books location",
		"description": "Requires a fresh native Owner or Admin session or an issued live Owner or Admin agent grant. Accepts the complete encoded content token. With preview true, reads Apple's location name, expiry and identifier without claiming the location or storing the token. Registration derives the identifier again from Apple and claims the confirmed exclusive location. Foreign clients or notifications on an unclaimed location are refused. An already registered location accepts an exact token replay only; a different token requires credential renewal. An admitted claim may finish at Apple, and activation requires live Owner or Admin authority. Asset refresh reports a partial catalogue observation separately from credential activation. Retry an uncertain provider result with the same token to recheck remote ownership. If the original token expired or was revoked, set recoverIncomplete to true and supply a replacement token. A fresh Owner or Admin session or a live Owner or Admin agent credential can finish registration once Apple confirms the same server still owns the selected location.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
			map[string]any{"$ref": "#/components/schemas/AppsBooksLocationPreviewRequest"},
			map[string]any{"$ref": "#/components/schemas/AppsBooksLocationSetupRequest"},
		}}}}},
		"responses": map[string]any{"200": map[string]any{"description": "Location preview or completed registration receipt", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
			map[string]any{"$ref": "#/components/schemas/AppsBooksLocationPreview"},
			map[string]any{"$ref": "#/components/schemas/AppsBooksLocationSetupReceipt"},
		}}}}}},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	for status, codes := range map[string][]string{
		"400": {"invalid-request", "apps-books-token-rejected"},
		"503": {"unavailable", "apps-books-registration-incomplete"},
	} {
		response := operation["responses"].(map[string]any)[status].(map[string]any)
		errorSchema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		errorSchema["properties"].(map[string]any)["error"] = map[string]any{"type": "string", "enum": codes}
	}
	schemas["AppsBooksLocations"] = closedOpenAPIObject([]string{"asOf", "locations"}, map[string]any{
		"asOf": map[string]any{"type": "string", "format": "date-time"},
		"locations": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"unitId", "libraryUid", "displayName", "state", "expiresAt"}, map[string]any{
			"unitId":      map[string]any{"type": "string", "format": "uuid"},
			"libraryUid":  text,
			"displayName": text,
			"state":       map[string]any{"type": "string", "enum": []string{appsbooks.LocationRegistered, appsbooks.LocationExpired, appsbooks.LocationIncomplete, appsbooks.LocationQuarantined}, "description": "incomplete: an admitted registration with no active credential, so Apple may already hold the claim."},
			"expiresAt":   map[string]any{"oneOf": []any{map[string]any{"type": "string", "format": "date-time"}, map[string]any{"type": "null"}}, "description": "The recorded expiry of the active credential."},
		})},
	})
	read := map[string]any{
		"summary":     "Read the recorded state of each Apps and Books location registration",
		"description": "FleetRead reauthorized in one read-only repeatable-read snapshot. Routed exactly where location registration is. No Apple call and no token, token fingerprint or sealed record. Same transport contract as the catalogue read.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"responses": map[string]any{"200": map[string]any{"description": "Recorded registrations", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsBooksLocations"}}}}},
	}
	addOpenAPIErrorSchemas(read, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	document["paths"].(map[string]any)[appsCataloguePath+"/locations"] = map[string]any{"get": read, "post": operation}
	addAppsBooksLocationRenewalOpenAPI(document, contentToken)
}

// addAppsBooksLocationRenewalOpenAPI describes a secret-bearing update to an
// existing location. It does not claim a location or reveal a token.
func addAppsBooksLocationRenewalOpenAPI(document map[string]any, contentToken map[string]any) {
	_, schemas := openAPIComponents(document)
	schemas["AppsBooksLocationRenewalRequest"] = closedOpenAPIObject([]string{"contentToken"}, map[string]any{"contentToken": contentToken})
	operation := map[string]any{
		"summary":     "Renew the Apple Apps and Books token for an existing location",
		"description": "Requires an Owner or Admin browser session with recent confirmation, or an issuer's agent credential. Apple must report the selected location and this server's existing claim for the new token. No new claim is sent. The active credential and expiry change in place; assignments and ledger history are retained. If catalogue refresh is pending the server retries it on its normal schedule. No Content-Encoding, Idempotency-Key or query.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "unitId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsBooksLocationRenewalRequest"}}}},
		"responses": map[string]any{"200": map[string]any{
			"description": "Credential renewed; catalogue refresh recorded or pending",
			"headers":     map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}},
			"content":     map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsBooksLocationSetupReceipt"}}},
		}},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
	forbidden := operation["responses"].(map[string]any)["403"].(map[string]any)
	forbidden["content"].(map[string]any)["application/json"] = map[string]any{"schema": map[string]any{"oneOf": []any{ownerErrorBodyOpenAPI("forbidden"), ownerErrorBodyOpenAPI("step-up-required")}}}
	document["paths"].(map[string]any)[appsBooksLocationRenewPath] = map[string]any{"post": operation}
}

// addAppsAssignmentOpenAPI documents the group assignment read and edit. The
// counts are licence assignments from the Apps and Books ledger; nothing
// observes an installation.
func addAppsAssignmentOpenAPI(document map[string]any) {
	limits, err := adminapi.LibraryAssignmentLimitsV1()
	if err != nil {
		panic(err)
	}
	_, schemas := openAPIComponents(document)
	paths := make(map[string]any)
	adamText := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.AdamIDBytes}
	pricingText := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.PricingParamBytes}
	id := map[string]any{"type": "string", "format": "uuid"}
	assignmentMode := map[string]any{"type": "string", "enum": []string{"required", "optional"}, "description": "Applies to the selected groups. Omission preserves existing modes and defaults new groups to required."}
	configuration := closedOpenAPIObject([]string{"bundleIdentifier", "revision", "assigned"}, map[string]any{
		"bundleIdentifier": map[string]any{"type": "string", "description": "Verified bundle for the Store ID."},
		"revision":         map[string]any{"type": "integer", "minimum": 1, "description": "Current Library revision, checked on save. Coverage follows future revisions."},
		"assigned":         map[string]any{"type": "boolean", "description": "False explicitly withdraws this group’s Library coverage. Other sources of coverage remain."},
		"assignmentId":     map[string]any{"type": "string", "format": "uuid", "description": "Current Library coverage ID. Omit only when expecting no coverage. Required for withdrawal."},
	})
	credentialRefs := func(write bool) map[string]any {
		keys := []string{"kind", "identifier", "declarationId"}
		if write {
			keys = append(keys, "revisionId")
		}
		return map[string]any{"type": "array", "description": "Exact saved references, not delivery evidence. Omit to preserve or send [] to clear. Unique identifier per kind. Assets must already cover current devices. No credentials or asset data are accepted.", "items": closedOpenAPIObject(keys, map[string]any{
			"kind":          map[string]any{"type": "string", "enum": []string{"password", "identity", "certificate"}},
			"identifier":    map[string]any{"type": "string", "minLength": 1, "description": "Non-blank app-defined identifier."},
			"declarationId": id, "revisionId": map[string]any{"type": "string", "format": "uuid", "description": "Current declaration revision checked at save. Omitted if unavailable on read. The saved reference follows the declaration."},
		})}
	}
	edit := closedOpenAPIObject([]string{"groupId"}, map[string]any{
		"groupId": id, "assignmentId": map[string]any{"type": "string", "format": "uuid", "description": "Current install assignment ID. Omit only for a new assignment."}, "configuration": configuration, "credentialRefs": credentialRefs(true),
	})
	edit["anyOf"] = []any{map[string]any{"required": []string{"configuration"}}, map[string]any{"required": []string{"credentialRefs"}}}
	automaticUpdates := appsAutomaticUpdatesOpenAPI("Always on, always off, or the device's own App Store settings. " + automaticUpdatesDelivery)
	group := closedOpenAPIObject([]string{"groupId", "assignedAt", "installMode", "removeOnUnassign", "removeOnUnenrol", "automaticUpdates"}, map[string]any{
		"assignmentId": id, "configuration": configuration, "credentialRefs": credentialRefs(false),
		"installMode": assignmentMode, "groupId": id, "assignedAt": map[string]any{"type": "string", "format": "date-time"},
		"removeOnUnassign": map[string]any{"type": "boolean", "description": "Requests command-route removal when this static assignment is withdrawn or a device leaves its roster and nothing else covers the app."},
		"removeOnUnenrol":  map[string]any{"type": "boolean", "description": "Saved intent for future InstallApplication commands. Declarative apps follow Apple's declaration lifecycle."},
		"automaticUpdates": automaticUpdates,
		"ownership":        codeOwnershipMetadataSchema(), "ownedAssignmentId": map[string]any{"type": "string", "format": "uuid", "description": "Install assignment ID, present with ownership. Name it to suspend code ownership."},
	})
	counts := closedOpenAPIObject([]string{"deployed", "pending", "failed"}, map[string]any{
		"deployed": map[string]any{"type": "integer", "minimum": 0, "description": "Licences Apple confirmed as assigned to a device or a Managed Apple Account. No installation is observed."},
		"pending":  map[string]any{"type": "integer", "minimum": 0, "description": "Serials with a prepared or accepted request, or an uncertain outcome awaiting reconciliation."},
		"failed":   map[string]any{"type": "integer", "minimum": 0, "description": "Serials whose newest request failed."},
	})
	item := closedOpenAPIObject([]string{"unitId", "adamId", "pricingParam", "groups", "counts"}, map[string]any{
		"unitId": id, "adamId": adamText, "pricingParam": pricingText,
		"groups":                 map[string]any{"type": "array", "items": group, "maxItems": limits.GroupsPerAsset},
		"counts":                 counts,
		"allocateDeviceLicences": map[string]any{"type": "boolean", "description": "Automatic licence allocation for assigned groups was explicitly enabled. This is not an install outcome."},
	})
	schemas["AppsAssignmentRead"] = closedOpenAPIObject([]string{"asOf", "items"}, map[string]any{
		"asOf":  map[string]any{"type": "string", "format": "date-time"},
		"items": map[string]any{"type": "array", "items": item, "description": "Every asset with an assigned group or a ledger row; an asset not listed has neither."},
	})
	schemas["AppsAssignmentRequest"] = closedOpenAPIObject([]string{"unitId", "adamId", "pricingParam", "groupIds"}, map[string]any{
		"unitId": id, "adamId": adamText, "pricingParam": pricingText,
		"installMode":              assignmentMode,
		"groupConfigurations":      map[string]any{"type": "array", "maxItems": limits.GroupsPerAsset, "items": edit, "description": "At most one edit per selected group. Saved atomically with group intent. Omitted choices are unchanged. Removing an install assignment does not withdraw independent Library coverage. Stale selections, unavailable assets and conflicting references return 409."},
		"groupIds":                 map[string]any{"type": "array", "items": id, "maxItems": limits.GroupsPerAsset, "uniqueItems": true, "description": "The exact groups the asset is assigned to. An empty list withdraws group assignments and releases only licences the plan allocated that no remaining assignment needs."},
		"allocateDeviceLicences":   map[string]any{"type": "boolean", "description": "Allocate licences for the selected groups by device or, on an iPhone or iPad under User Enrolment, by Managed Apple Account. Omission preserves existing intent. False stops allocating to groups and releases only licences allocated by the plan that no remaining licence assignment needs."},
		"removeOnUnassignGroupIds": map[string]any{"type": "array", "items": id, "maxItems": limits.GroupsPerAsset, "uniqueItems": true, "description": "Exact opted-in subset of groupIds. Omission preserves saved choices; new groups default off. Enabling requires device.destructive. Only MDM roster exits or withdrawals with no other coverage and a current acknowledged command install qualify. An edit or on-demand evaluation that causes one must also be authorised for device.destructive. A scheduled evaluation of a group rule involves no person: the saved choice authorises the removal, which is audited without an actor. To withdraw without automatic removal, turn off the option in a separate edit first."},
		"removeOnUnenrolGroupIds":  map[string]any{"type": "array", "items": id, "maxItems": limits.GroupsPerAsset, "uniqueItems": true, "description": "Exact opted-in subset of groupIds. Omission preserves existing intent; new assignments default off. Enabling requires device.destructive. Only affects future InstallApplication commands; any covering assignment left off takes precedence."},
		"groupAutomaticUpdates": map[string]any{"type": "array", "maxItems": limits.GroupsPerAsset, "items": closedOpenAPIObject([]string{"groupId", "automaticUpdates"}, map[string]any{
			"groupId": id, "automaticUpdates": automaticUpdates,
		}), "description": "At most one choice for each selected group. Omitted groups keep theirs; new groups default to always-on."},
	})
	read := map[string]any{
		"summary":     "Read the groups each Apps and Books asset is assigned to, with ledger counts",
		"parameters":  []any{map[string]any{"name": "includeConfiguration", "in": "query", "schema": map[string]any{"type": "boolean", "const": true}, "description": "Also return assignment IDs, current Library coverage and credential references for authorised groups. Requires operations.create as well as FleetRead. Omit for the ordinary view."}},
		"description": "FleetRead reauthorized in one read-only repeatable-read snapshot. Counts are licence assignments per device serial or Managed Apple Account. Devices under User Enrolment share one licence per app and account in the same library. Deployed is an Apple-confirmed licence, never an installation.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"responses":   map[string]any{"200": map[string]any{"description": "Assignments", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsAssignmentRead"}}}}},
	}
	addOpenAPIErrorSchemas(read, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	confirmation := map[string]any{"type": "string", "pattern": removalConfirmationPattern}
	direct := closedOpenAPIObject([]string{"unitId", "adamId", "pricingParam", "enrolmentId", "assigned"}, map[string]any{
		"unitId": id, "adamId": adamText, "pricingParam": pricingText, "enrolmentId": id,
		"assigned":         map[string]any{"type": "boolean"},
		"removeOnUnassign": map[string]any{"type": "boolean", "description": "Opt in to eligible confirmed removal. Requires device.destructive to turn on. Default off for a new assignment; omission preserves a saved choice."},
		"removeOnUnenrol":  map[string]any{"type": "boolean", "description": "Request Apple to remove the app when the management profile is removed. Only affects future InstallApplication commands, and only when all covering assignments opt in. Requires device.destructive to turn on. Default off; omission preserves a saved choice."},
		"automaticUpdates": appsAutomaticUpdatesOpenAPI("Default always-on for a new assignment; omission preserves a saved choice. " + automaticUpdatesDelivery),
		"previewRemoval":   map[string]any{"const": true},
		"confirmation":     confirmation,
	})
	// Assigning may set removal options. Withdrawal may preview or confirm, not both.
	direct["if"] = map[string]any{"properties": map[string]any{"assigned": map[string]any{"const": true}}}
	direct["then"] = map[string]any{"not": map[string]any{"anyOf": []any{
		map[string]any{"required": []string{"previewRemoval"}}, map[string]any{"required": []string{"confirmation"}},
	}}}
	direct["else"] = map[string]any{"not": map[string]any{"anyOf": []any{
		map[string]any{"required": []string{"removeOnUnassign"}}, map[string]any{"required": []string{"removeOnUnenrol"}},
		map[string]any{"required": []string{"automaticUpdates"}},
		map[string]any{"required": []string{"previewRemoval", "confirmation"}},
	}}}
	schemas["AppsDirectAssignmentRequest"] = direct
	schemas["AppsDirectRemovalPreview"] = closedOpenAPIObject([]string{"confirmation", "bundleIdentifier", "enrolmentId"}, map[string]any{
		"confirmation": confirmation, "bundleIdentifier": map[string]any{"type": "string"}, "enrolmentId": id,
	})
	schemas["ManagedAppRemovalReceipt"] = managedAppRemovalReceiptOpenAPI(id)
	write := map[string]any{
		"summary":     "Replace an Apps and Books asset's groups or set one direct device assignment",
		"description": "Needs operations.create. Group edits replace only group assignments. Withdrawing an opted-in static group may also queue a management check; the saved option on the withdrawn group applies. Each group whose assignment is created, changed or withdrawn gets one audit event with its options before and after, and an unchanged save writes none. Audit records the check command UUID for outcome lookup. A direct edit cannot mix group fields. Assigning a device adds required intent and authorises licence allocation. Ordinary direct withdrawal does not request command-route uninstall. Review or confirm uninstall only for a direct assignment that opted in and has a current acknowledged command install. This needs device.destructive in addition to operations.create. Use previewRemoval to review the exact app and device without writing. Supply that review's confirmation to retire the assignment and queue a management check only if nothing else needs the app. A refusal leaves the assignment unchanged. Read the receipt using the managed app removal outcomes route.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
			map[string]any{"$ref": "#/components/schemas/AppsAssignmentRequest"},
			map[string]any{"$ref": "#/components/schemas/AppsDirectAssignmentRequest"},
		}}}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Reviewed direct withdrawal, no changes", "content": removalOpenAPIContent(map[string]any{"$ref": "#/components/schemas/AppsDirectRemovalPreview"})},
			"202": map[string]any{"description": "Direct assignment withdrawn, management check queued", "content": removalOpenAPIContent(map[string]any{"$ref": "#/components/schemas/ManagedAppRemovalReceipt"})},
			"204": map[string]any{"description": "Assignment saved"},
		},
	}
	addOpenAPIErrorSchemas(write, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"})
	addCodeOwnedConflict(write)
	paths[appsCataloguePath+"/assignments"] = map[string]any{"get": read, "put": write}
	addAppsAssignmentDevicesOpenAPI(paths, schemas, id, adamText, pricingText)
	addBrowserSessionPaths(document, paths)
}

// automaticUpdatesDelivery says when a saved choice reaches a device and which
// one decides. It is saved intent: only the device's report shows an update.
const automaticUpdatesDelivery = "Sent as Apple's AutomaticAppUpdates with a declared app, on iOS, iPadOS, macOS and visionOS 26 or later. An app already on a device gets a changed choice as a revised declaration in a later maintenance pass; Apple does not document whether the device then keeps the app's data. Where several assignments cover one app on a device, a direct assignment decides; otherwise always-on wins over store-settings, and store-settings over always-off."

func appsAutomaticUpdatesOpenAPI(description string) map[string]any {
	return map[string]any{"type": "string", "enum": appsbooks.AutomaticUpdateChoices(), "description": description}
}

func addAppsAssignmentDevicesOpenAPI(paths, schemas map[string]any, id, adam, pricing map[string]any) {
	stamp := map[string]any{"type": "string", "format": "date-time"}
	nullableStamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	request := closedOpenAPIObject([]string{"operation", "state", "at"}, map[string]any{
		"operation": map[string]any{"type": "string", "enum": []string{"ASSOCIATE", "DISASSOCIATE"}},
		"state":     map[string]any{"type": "string", "enum": []string{"prepared", "pending", "confirmed", "failed", "abandoned", "unconfirmed"}},
		"at":        stamp,
	})
	installMode := map[string]any{"type": "string", "enum": []string{"Required", "Optional"}}
	installStates := []string{"awaiting-bundle", "awaiting-licence", "awaiting-delivery", "blocked", "licence-rejected", "licence-failed", "install-queued", "install-acknowledged", "install-failed", "install-parked", "install-result-unavailable", "declaration-assigned", "declaration-reported", "installed"}
	nullableText := map[string]any{"type": []string{"string", "null"}}
	reportedVersion := map[string]any{"type": "string", "description": "The app version the device last reported for a declared app. Absent when it reported none."}
	install := closedOpenAPIObject([]string{"state", "reason", "bundleIdentifier", "at", "installMode"}, map[string]any{
		"installMode":      installMode,
		"state":            map[string]any{"type": "string", "enum": installStates, "description": "install-acknowledged means the device accepted InstallApplication; it is not inventory proof that the app is installed. declaration-assigned means an app.managed declaration is in the device's declaration set with no report for it yet; declaration-reported carries the app state the device reported as the reason; installed means the device reported the app managed, with its update state as the reason (available, prompting-for-update, prompting-for-update-login, updating or failed). A null reason means the device reported no available update."},
		"reason":           nullableText,
		"bundleIdentifier": nullableText,
		"at":               stamp,
		"reportedVersion":  reportedVersion,
		"modeChangeReason": map[string]any{"type": "string"},
	})
	device := closedOpenAPIObject([]string{"enrolmentId", "licence", "licenceAt", "request", "install"}, map[string]any{
		"install":           map[string]any{"oneOf": []any{install, map[string]any{"type": "null"}}},
		"enrolmentId":       id,
		"licence":           map[string]any{"type": "string", "enum": []string{"assigned", "released", "uncertain", "unrecorded", "not-device-enrolment", "identity-unavailable", "identity-ambiguous"}},
		"licenceAt":         nullableStamp,
		"request":           map[string]any{"oneOf": []any{request, map[string]any{"type": "null"}}},
		"licenceAutomation": map[string]any{"type": "string", "enum": []string{"queued", "pending", "assigned", "withdrawn", "device-ineligible", "install-right-missing", "asset-unavailable", "location-unavailable", "licence-outcome-unknown", "licence-conflict", "retry-exhausted", "managed-account-pending"}, "description": "Current licence automation state. On User Enrolment, managed-account-pending means Apple has not yet associated the person's Managed Apple Account with the Apps and Books library."},
		"removeOnUnassign":  map[string]any{"type": "boolean", "description": "Present only for a current direct assignment. True opts in to confirmed command-route removal; it never removes an app automatically."},
		"removeOnUnenrol":   map[string]any{"type": "boolean", "description": "Present only for a current direct assignment. Saved intent for future InstallApplication commands, not a device outcome."},
		"automaticUpdates":  appsAutomaticUpdatesOpenAPI("Present only for a current direct assignment. " + automaticUpdatesDelivery),
	})
	managementApp := map[string]any{"type": "string", "enum": []string{appsbooks.ManagementAppNotConfigured, appsbooks.ManagementAppNotReported, appsbooks.ManagementAppInstalled}, "description": "Whether the device's current managed app report shows the management app named in Settings (mdm.managementApp.bundleId) in the managed state. An iPhone or iPad needs a management app to show Optional offers. not-configured: Settings names none. not-reported: no current report shows it managed, including a report from an earlier authentication generation. installed: the current report shows it managed. Advice only: this state does not block an Optional assignment. It does not verify the app's Managed App Installation UI entitlement or confirm that the device can show an offer. Check each Optional app's licence and delivery status separately. Same states as systemViewReadiness.managementApp."}
	heldBack := closedOpenAPIObject([]string{"count", "minimumVersion"}, map[string]any{
		"count":          map[string]any{"type": "integer", "minimum": 1},
		"minimumVersion": map[string]any{"type": "string", "description": "The first iOS and iPadOS release that can show an Optional app offer."},
	})
	heldBack["description"] = "Present only when an Optional offer is held back from at least one device of this assignment because its iOS or iPadOS is older than minimumVersion. The count covers the whole assignment, not just this page. The held offer is published without admin action once the device reports minimumVersion or later."
	count := map[string]any{"type": "integer", "minimum": 0}
	installedApps := closedOpenAPIObject([]string{"devices", "alwaysOn"}, map[string]any{
		"devices": count, "alwaysOn": count,
		"groups": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"groupId", "devices", "alwaysOn"}, map[string]any{"groupId": id, "devices": count, "alwaysOn": count}), "description": "Per assigned group. A device in two groups counts in both; one with a direct assignment counts in neither, because that assignment decides. Absent when one enrolmentId is selected or no group is assigned."},
	})
	installedApps["description"] = "Devices already sent this app as a declaration that can carry automaticUpdates. A changed choice sends each of them a revised declaration, apart from those that already have it. alwaysOn is the part whose app already has automatic updates on. The count covers the whole assignment, not just this page, or the one selected enrolmentId."
	schemas["AppsAssignmentDevices"] = closedOpenAPIObject([]string{"asOf", "devices", "nextAfter", "installedApps"}, map[string]any{
		"installedApps": installedApps,
		"asOf":          stamp, "devices": map[string]any{"type": "array", "items": device},
		"nextAfter":        map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"optionalHeldBack": heldBack,
		"optionalWithoutManagementApp": closedOpenAPIObject([]string{"count", "enrolmentIds"}, map[string]any{
			"count":        map[string]any{"type": "integer", "minimum": 0},
			"enrolmentIds": map[string]any{"type": "array", "items": id, "description": "In enrolment ID order, at most one owner page; count is the total."},
		}),
	})
	parameter := func(name string, required bool, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": required, "schema": schema}
	}
	read := map[string]any{
		"summary":     "Read per-device Apps and Books licence evidence for one assigned asset",
		"description": "Current direct and group assignments and active devices previously handled by this licence assignment, in enrolment ID order. Reauthorizes FleetRead in a read-only snapshot. The exact library, app and pricing parameter select Apple ledger evidence. A prepared job is not proof of submission; no state here proves installation. Follow nextAfter for the next page, or select one exact enrolmentId instead of after. Unless one enrolmentId is selected, optionalWithoutManagementApp counts the targeted iPhones and iPads that carry this app as Optional and whose current managed app report does not show the management app (not-configured or not-reported, as in managementApp), and lists them. This count is advice only and does not govern publication. Check the assigned app's licence and delivery state separately; this count does not indicate whether a device can show the offer.",
		"parameters":  []map[string]any{parameter("unitId", true, id), parameter("adamId", true, adam), parameter("pricingParam", true, pricing), parameter("after", false, id), parameter("enrolmentId", false, id)},
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"responses":   map[string]any{"200": map[string]any{"description": "Device licence evidence", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsAssignmentDevices"}}}}},
	}
	addOpenAPIErrorSchemas(read, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[appsAssignmentDevicesPath] = map[string]any{"get": read}

	deviceInstall := closedOpenAPIObject([]string{"unitId", "adamId", "pricingParam", "bundleIdentifier", "state", "reason", "at", "installMode"}, map[string]any{
		"installMode": installMode,
		"unitId":      id, "adamId": adam, "pricingParam": pricing,
		"bundleIdentifier": nullableText,
		"state":            map[string]any{"type": "string", "enum": installStates},
		"reason":           nullableText,
		"at":               stamp,
		"reportedVersion":  reportedVersion,
		"modeChangeReason": map[string]any{"type": "string"},
	})
	observation := closedOpenAPIObject([]string{"source", "at"}, map[string]any{
		"source": map[string]any{"type": "string", "enum": []string{"declaration", "inventory"}}, "at": stamp,
	})
	assignment := closedOpenAPIObject([]string{"unitId", "adamId", "pricingParam", "bundleIdentifier", "installMode", "coverage", "allocation", "allocationAt", "observation"}, map[string]any{
		"unitId": id, "adamId": adam, "pricingParam": pricing, "bundleIdentifier": nullableText,
		"installMode":  map[string]any{"oneOf": []any{installMode, map[string]any{"type": "null"}}},
		"coverage":     map[string]any{"type": "string", "enum": []string{"covered", "withdrawn"}},
		"allocation":   map[string]any{"type": "string", "enum": []string{"assigned", "released", "uncertain", "unknown"}},
		"allocationAt": nullableStamp,
		"observation":  map[string]any{"oneOf": []any{observation, map[string]any{"type": "null"}}},
	})
	schemas["AppsDeviceInstalls"] = closedOpenAPIObject([]string{"asOf", "installs"}, map[string]any{
		"asOf": stamp, "installs": map[string]any{"type": "array", "items": deviceInstall},
		"assignments":   map[string]any{"type": "array", "items": assignment, "description": "Exact Mac enrolment only. Coverage describes assignment intent, not eligibility to deliver. Withdrawal is neither licence release nor uninstallation. A null observation means installation is unknown."},
		"managementApp": managementApp,
	})
	installs := map[string]any{
		"summary":     "Read the Apps and Books installs assignments created for one device",
		"description": "Reauthorizes FleetRead in a read-only snapshot. Each row is one assigned app and its outcome: waiting on a verified bundle identifier or licence, blocked, the state of the queued InstallApplication command, or, on devices that take the app.managed declaration, what the device reported for it. Acknowledged is the device accepting the command, not proof of installation; installed is the device reporting the app managed. For an iPhone or iPad, managementApp says whether the management app that shows Optional offers is installed; it is advice only and an Optional assignment is never refused for it.",
		"parameters":  []map[string]any{parameter("enrolmentId", true, id)},
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"responses":   map[string]any{"200": map[string]any{"description": "Device installs", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AppsDeviceInstalls"}}}}},
	}
	addOpenAPIErrorSchemas(installs, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	paths[appsDeviceInstallsPath] = map[string]any{"get": installs}
}
