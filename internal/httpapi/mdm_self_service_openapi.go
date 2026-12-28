package httpapi

import (
	"fmt"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

func selfServiceRequestOpenAPISchema(uuidSchema, timestamp, text map[string]any) map[string]any {
	nullableUUID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	nullableText := map[string]any{"type": []string{"string", "null"}, "minLength": 1}
	return closedOpenAPIObject([]string{"id", "source", "itemId", "itemDisplayName", "offerId", "revisionId", "targetVersion", "deviceId", "deviceDisplayName", "enrolmentId", "localUid", "approval", "requestedAt", "state", "stateAt", "reason", "decidedByUserId", "deliveryId"}, map[string]any{
		"id": uuidSchema, "source": map[string]any{"type": "string", "enum": []string{pkgcatalogue.SelfServiceSourceSignedPackage}},
		"itemId": uuidSchema, "itemDisplayName": text, "offerId": uuidSchema, "revisionId": uuidSchema, "targetVersion": text, "deviceId": uuidSchema, "deviceDisplayName": nullableText, "enrolmentId": uuidSchema,
		"localUid": map[string]any{"type": "integer", "minimum": 1}, "approval": map[string]any{"type": "string", "enum": []string{pkgcatalogue.ApprovalRequired, pkgcatalogue.ApprovalNotRequired}},
		"requestedAt": timestamp,
		"state": map[string]any{"type": "string", "enum": []string{pkgcatalogue.RequestAwaitingApproval, pkgcatalogue.RequestAwaitingInventory, pkgcatalogue.RequestQueued, pkgcatalogue.RequestAwaitingConfirmation, pkgcatalogue.RequestConfirmed, pkgcatalogue.RequestFailed, pkgcatalogue.RequestRejected},
			"description": "awaiting-inventory means the request needs no approval and nothing is queued, because the Mac had no fresh inventory answer to decide it. awaiting-confirmation means the Mac acknowledged the install; only confirmed means an inventory answer after that acknowledgement reported the expected item and version, and any post-install script exited 0. queued includes a wait for the pre-install script."},
		"stateAt":         timestamp,
		"reason":          map[string]any{"type": []string{"string", "null"}, "maxLength": catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum, "description": "The closed failure code (install-refused, delivery-lost, not-verified, re-enrolled, offer-withdrawn, preinstall-script-failed, not-sent or postinstall-script-failed) when failed, or the administrator's reason when rejected. When awaiting-inventory, awaiting-inventory until the Mac has a fresh inventory answer, then ask-again: the same local user's next submission decides the delivery. When awaiting-approval, awaiting-inventory while the Mac has no fresh answer. When queued, awaiting-script until the package is sent after its pre-install script; deliveryId is null exactly then."},
		"decidedByUserId": nullableUUID, "deliveryId": nullableUUID,
	})
}

func correlationAuthorOpenAPISchema(description string) map[string]any {
	name := map[string]any{"type": []string{"string", "null"}, "minLength": 1}
	return map[string]any{"description": description, "oneOf": []any{
		closedOpenAPIObject([]string{"kind", "name"}, map[string]any{
			"kind": map[string]any{"const": "agent-credential"}, "name": name,
		}),
		closedOpenAPIObject([]string{"kind", "name"}, map[string]any{
			"kind": map[string]any{"const": "automatic-enrolment", "description": "Automatic agent rollout linked the pair. No person confirmed it."}, "name": map[string]any{"type": "null"},
		}),
		closedOpenAPIObject([]string{"kind", "name", "userId"}, map[string]any{
			"kind": map[string]any{"const": "user"}, "name": name, "userId": map[string]any{"type": "string", "format": "uuid"},
		}),
	}}
}

// addMDMSelfServiceOpenAPI documents the Owner's self-service routes (#1573).
func addMDMSelfServiceOpenAPI(document map[string]any) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	catalogueLimits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		panic(err)
	}
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	uuidSchema := map[string]any{"type": "string", "format": "uuid"}
	nullableUUID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	nullableTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 255}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	approval := map[string]any{"type": "string", "enum": []string{pkgcatalogue.ApprovalRequired, pkgcatalogue.ApprovalNotRequired}}
	policy := map[string]any{"type": "string", "enum": []string{pkgcatalogue.PolicyFixed, pkgcatalogue.PolicyFollowApproved}}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."}
	pathID := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": uuidSchema}
	}
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	jsonResponse := func(description, schema string) map[string]any {
		return map[string]any{"description": description, "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": ref(schema)}}}
	}
	operation := func(summary, description, capability string, parameters []map[string]any, responses map[string]any, errors map[string]string) map[string]any {
		op := map[string]any{"summary": summary, "description": description, "x-capability": capability, "security": security, "parameters": append([]map[string]any{csrf}, parameters...), "responses": responses}
		addOpenAPIErrorSchemas(op, errors)
		return op
	}
	readErrors := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"}
	writeErrors := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "409": "invalid-state", "503": "unavailable"}

	schemas["MDMSelfServiceOffer"] = closedOpenAPIObject([]string{"id", "source", "itemId", "groupId", "versionPolicy", "revisionId", "approval", "createdAt", "createdByUserId", "withdrawnAt", "withdrawnByUserId"}, map[string]any{
		"id": uuidSchema, "source": map[string]any{"type": "string", "enum": []string{pkgcatalogue.SelfServiceSourceSignedPackage}}, "itemId": uuidSchema, "groupId": uuidSchema,
		"versionPolicy": policy, "revisionId": nullableUUID, "approval": approval, "createdAt": timestamp, "createdByUserId": uuidSchema,
		"withdrawnAt": nullableTime, "withdrawnByUserId": nullableUUID,
		"systemView": closedOpenAPIObject([]string{"enrolmentId", "available", "packageState", "packageObservedAt", "observedAppVersion", "appObservedAt"}, map[string]any{
			"enrolmentId":        nullableUUID,
			"available":          map[string]any{"type": "boolean", "description": "The recorded native pair passes the target and private delivery checks. Not a management-app check or a statement of exclusive update ownership."},
			"packageState":       map[string]any{"type": []string{"string", "null"}, "description": "Device package status for this publication, distinct from app inventory."},
			"packageObservedAt":  nullableTime,
			"observedAppVersion": map[string]any{"type": []string{"string", "null"}, "description": "Matching fresh app inventory after the exact installer's reported receipt. This does not prove the installer ran."},
			"appObservedAt":      nullableTime,
		}),
	})
	schemas["MDMSelfServiceOffers"] = closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMSelfServiceOffer")}, "truncated": map[string]any{"type": "boolean"},
		"systemViewReadiness": closedOpenAPIObject([]string{"targetEligibility", "managementApp"}, map[string]any{
			"targetEligibility": map[string]any{"type": "string", "enum": []string{
				pkgcatalogue.SystemViewTargetEligible, pkgcatalogue.SystemViewTargetUnsupported, pkgcatalogue.SystemViewTargetSupervisionUnconfirmed,
				pkgcatalogue.SystemViewTargetUnsupportedView, pkgcatalogue.SystemViewTargetDeclarationUnavailable,
			}, "description": "Only the enrolment's platform, supervision, OS and current declarative capabilities. Eligible does not imply item, group, ownership, delivery or install readiness."},
			"managementApp": map[string]any{"type": "string", "enum": []string{pkgcatalogue.SystemViewManagementAppNotConfigured, pkgcatalogue.SystemViewManagementAppNotReported, pkgcatalogue.SystemViewManagementAppInstalled}, "description": "Whether the Mac's current managed app report shows the management app named in Settings (mdm.managementApp.bundleId) in the managed state. Apple's system view needs that app. not-configured: Settings names none. not-reported: no current report shows it managed, including an app installed outside management. installed: the current report shows it managed."},
		}),
	})
	schemas["MDMSelfServiceRequest"] = selfServiceRequestOpenAPISchema(uuidSchema, timestamp, text)
	listItem := selfServiceRequestOpenAPISchema(uuidSchema, timestamp, text)
	listItem["properties"].(map[string]any)["correlationAuthor"] = correlationAuthorOpenAPISchema("Latest manual binding author, only on browser reads of pending requests whose stored enrolment still matches the current target.")
	schemas["MDMSelfServiceRequestListItem"] = listItem
	schemas["MDMSelfServiceRequests"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMSelfServiceRequestListItem")},
		"nextCursor": map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": limits.CursorUTF8Bytes, "description": "Pass as cursor for the next page. Null on the last page."},
	})

	schemas["MDMStoreRequest"] = closedOpenAPIObject([]string{"id", "source", "itemId", "itemDisplayName", "appStoreId", "offerId", "deviceId", "deviceDisplayName", "enrolmentId", "localUid", "requestedAt", "state", "stateAt", "reason"}, map[string]any{
		"id": uuidSchema, "source": map[string]any{"type": "string", "enum": []string{pkgcatalogue.SelfServiceSourceLicensedStore}},
		"itemId": uuidSchema, "itemDisplayName": map[string]any{"type": "string", "minLength": 1, "description": "Apple's name for the app, else its bundle or App Store identifier."},
		"appStoreId": map[string]any{"type": "string", "minLength": 1}, "offerId": map[string]any{"type": "string", "format": "uuid", "description": "The optional group assignment that offers the app."},
		"deviceId": uuidSchema, "deviceDisplayName": map[string]any{"type": []string{"string", "null"}, "minLength": 1}, "enrolmentId": uuidSchema, "localUid": map[string]any{"type": "integer", "minimum": 1}, "requestedAt": timestamp,
		"state": map[string]any{"type": "string", "enum": []string{appsbooks.StoreRequestAwaitingLicence, appsbooks.StoreRequestOnHold, appsbooks.StoreRequestQueued, appsbooks.StoreRequestAwaitingConfirmation, appsbooks.StoreRequestConfirmed, appsbooks.StoreRequestFailed},
			"description": "awaiting-licence means no licence is confirmed for this Mac yet. on-hold means delivery cannot start now. awaiting-confirmation means the Mac accepted the install. Only confirmed means the Mac gave evidence of the install made for this request."},
		"stateAt": timestamp,
		"reason":  map[string]any{"type": []string{"string", "null"}, "minLength": 1, "description": "Always present when on-hold or failed."},
	})
	schemas["MDMStoreRequests"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMStoreRequest")},
		"nextCursor": map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": limits.CursorUTF8Bytes, "description": "Pass as cursor for the next page. Null on the last page."},
	})

	offer := operation("Offer a catalogue item in self-service",
		"Requires a browser session holding operations.create (the same authority as assigning it) or an agent credential admitted for operations.create. Offers the item to one device group, fixed to an approved revision or following approved releases, with or without administrative approval. An offer without approval must be fixed (400 otherwise). It is a standing choice: it stays live when the person or the agent credential that made it loses access, until it is withdrawn. Macs in the group whose enrolment can take a catalogue delivery list it; nothing is installed until a Mac asks. A Mac a standing assignment of the item covers is offered nothing: the assignment is its one delivery owner. One delivery route owns each item: a companion offer needs the route command and a System View offer needs declaration, otherwise 409 with error delivery-route. The item's scripts run around the install. A request from a Mac that cannot run them is refused. For a System View offer, a Mac below the macOS minimum that the package names is 409 with error os-below-minimum, and one whose macOS version is not known is 409 with error os-inventory-unavailable. A companion offer is still made for such a Mac, which cannot request it until it reports a new enough version. The same live offer for the group returns it with 200; a different live offer for the group, or an unapproved revision, is 409. An item already holding "+fmt.Sprint(catalogueLimits.LiveAssignmentsPerItem)+" live offers is 409 with error assignment-limit. Appends mdm.self-service.offer-set.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"201": jsonResponse("Offered", "MDMSelfServiceOffer"), "200": jsonResponse("The same offer already exists", "MDMSelfServiceOffer")}, writeErrors)
	offer["requestBody"] = jsonBody(closedOpenAPIObject([]string{"groupId", "versionPolicy", "approval"}, map[string]any{
		"groupId": uuidSchema, "versionPolicy": policy, "approval": approval, "revisionId": map[string]any{"type": "string", "format": "uuid", "description": "Required for fixed, refused for follow-approved."},
		"systemViewEnrolmentId": map[string]any{"type": "string", "format": "uuid", "description": "Publish a fixed approval-free hosted revision to this eligible Mac in the group. It must have a compatible management app installed."},
		"refreshSystemView":     map[string]any{"type": "boolean", "description": "Refresh an existing system install offer with the same group, fixed revision and Mac. Queues declaration sync and does not create an offer."},
	}))
	paths[mdmSelfServiceOffersPath] = map[string]any{
		"get": operation("Read a catalogue item's self-service offers",
			fmt.Sprintf("Requires fleet.read. Live offers first, newest first, at most %d. Pass systemViewEnrolmentId to also read a target preflight. This does not publish or select a fallback. An unknown, retired or non-device enrolment returns 404.", limits.PageItems),
			"fleet.read", []map[string]any{pathID("itemId"), {"name": systemViewEnrolmentQuery, "in": "query", "required": false, "schema": uuidSchema, "description": "Canonical device enrolment UUID. Adds systemViewReadiness to the response."}}, map[string]any{"200": jsonResponse("Offers", "MDMSelfServiceOffers")}, readErrors),
		"post": offer,
	}
	withdraw := operation("Withdraw a self-service offer",
		"Requires a browser session holding operations.create or an agent credential admitted for operations.create. Records the one withdrawal; withdrawing a withdrawn offer returns it unchanged. Macs stop listing the item and an undecided request under it can no longer be approved. It neither uninstalls nor recalls a delivery already queued. Appends mdm.self-service.offer-withdrawn.",
		"operations.create", []map[string]any{pathID("itemId"), pathID("offerId")}, map[string]any{"200": jsonResponse("Withdrawn", "MDMSelfServiceOffer")}, writeErrors)
	withdraw["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{}))
	paths[mdmSelfServiceWithdrawalPath] = map[string]any{"post": withdraw}

	macFilter := func(name, other, record string) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "schema": uuidSchema, "description": "Read only the requests of one Mac, by " + record + ". Not together with " + other + "."}
	}
	searchFilter := map[string]any{"name": selfServiceSearchQuery, "in": "query", "required": false, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CursorUTF8Bytes}, "description": "Case-insensitive literal search by app name or Mac name. Repeat it with each cursor."}
	stateFilter := map[string]any{"name": selfServiceStateQuery, "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{pkgcatalogue.RequestStateFilterAwaitingApproval, pkgcatalogue.RequestStateFilterOther}}, "description": "Narrow to requests awaiting approval, or to all other requests. Repeat it with each cursor."}
	paths[mdmSelfServiceRequestsPath] = map[string]any{"get": operation("Read self-service requests",
		fmt.Sprintf("Requires a browser session holding fleet.read. Requests from Macs for signed packages, at most %d per page, each with its state, when it began and why it failed or was rejected: those awaiting approval first, then the rest, newest first in each, so every request still to be decided is reached. Pass deviceId or enrolmentId to read one Mac's requests, search to match app or Mac name, and state to narrow to awaiting-approval or other requests, repeating them with each cursor. Follow nextCursor until it is null. A newer request never moves a later page; a request decided between two pages may be read again with its new state. A confirmed request has current evidence of the expected item and version.", limits.PageItems),
		"fleet.read", []map[string]any{{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CursorUTF8Bytes}, "description": "The nextCursor of the page before. Any other value, and one whose request is gone, is 400: read again from the first page."}, macFilter(selfServiceDeviceQuery, selfServiceEnrolmentQuery, "its agent device"), macFilter(selfServiceEnrolmentQuery, selfServiceDeviceQuery, "its MDM enrolment"), searchFilter, stateFilter}, map[string]any{"200": jsonResponse("Requests", "MDMSelfServiceRequests")}, readErrors)}
	paths[mdmStoreRequestsPath] = map[string]any{"get": operation("Read App Store requests",
		fmt.Sprintf("Requires fleet.read. Requests from Macs for licensed App Store apps that a group assignment makes optional, newest first, at most %d per page, each with its state, when it began and why it is held or failed. They need no approval. Pass deviceId or enrolmentId to read one Mac's requests, and search to match app or Mac name, repeating them with each cursor. Follow nextCursor until it is null.", limits.PageItems),
		"fleet.read", []map[string]any{{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CursorUTF8Bytes}, "description": "The nextCursor of the page before. A value in any other form is 400."}, macFilter(selfServiceDeviceQuery, selfServiceEnrolmentQuery, "its agent device"), macFilter(selfServiceEnrolmentQuery, selfServiceDeviceQuery, "its MDM enrolment"), searchFilter}, map[string]any{"200": jsonResponse("Requests", "MDMStoreRequests")}, readErrors)}
	approve := operation("Approve a self-service request",
		"Requires a browser session holding operations.create or an agent credential admitted for operations.create. Records the one approval and queues the request's one delivery through the enterprise application producer (appending mdm.application.delivery-requested and mdm.self-service.approved). Approving an approved request returns it and queues nothing. While the Mac has no fresh inventory answer nothing is approved: the Mac is asked for one and the request is returned still awaiting-approval with reason awaiting-inventory, to be approved once it has answered. 409 when the request is rejected, needs no approval or was replaced by a later one, its offer was withdrawn, a standing assignment delivers the item to the Mac, the Mac's fresh answer reports a newer version or one that cannot be compared, the revision has no vendor URL and this server no hosted origin, or the Mac can no longer take it; the cause says which. An agent credential approves with its issuer's authority, and 403 means that the caller may not approve. A Mac below the macOS minimum that the package names is 409 with error os-below-minimum, and one whose macOS version is not known is 409 with error os-inventory-unavailable. 503 while delivery is unavailable.",
		"operations.create", []map[string]any{pathID("requestId")}, map[string]any{"200": jsonResponse("Approved, or still awaiting approval while the Mac has no fresh inventory answer", "MDMSelfServiceRequest")}, writeErrors)
	approve["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{}))
	paths[mdmSelfServiceApprovalPath] = map[string]any{"post": approve}
	reject := operation("Reject a self-service request",
		"Requires a browser session holding operations.create or an agent credential admitted for operations.create. Records the one rejection with a one-line reason the requester and the console see. Rejecting a rejected request returns it unchanged; an approved request, or one that needs no approval, is 409. Appends mdm.self-service.rejected without the reason.",
		"operations.create", []map[string]any{pathID("requestId")}, map[string]any{"200": jsonResponse("Rejected", "MDMSelfServiceRequest")}, writeErrors)
	reject["requestBody"] = jsonBody(closedOpenAPIObject([]string{"reason"}, map[string]any{"reason": map[string]any{"type": "string", "minLength": 1, "maxLength": catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum}}))
	paths[mdmSelfServiceRejectionPath] = map[string]any{"post": reject}
}

// addAgentManagedItemsOpenAPI documents the device-session routes (#1573).
func addAgentManagedItemsOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuidSchema := map[string]any{"type": "string", "format": "uuid", "not": map[string]any{"const": "00000000-0000-0000-0000-000000000000"}}
	text := func(limit uint64) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": limit, "x-maxUtf8Bytes": limit}
	}
	managedText := text(catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum)
	timestamp := map[string]any{"type": "string", "format": "date-time", "description": "RFC 3339 in UTC."}
	localUser, _, _ := catalogueCreatorOpenAPISchemas()
	source := map[string]any{"type": "string", "enum": []string{pkgcatalogue.SelfServiceSourceSignedPackage}}
	schemaVersion := map[string]any{"const": catalogueprotocol.CatalogueV1FormatVersion}
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	cursor := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]+(?![\\s\\S])", "minLength": catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes, "maxLength": catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes,
		"description": "Pass nextCursor from the same device, enrolment, local user and audit session, and trimmed search. Omit to start over; empty, null, malformed and cross-scope values return 400."}
	reason := text(catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum)
	reason["description"] = "A trimmed line with no ASCII control characters or DEL. Required for a rejected request."
	schemas["AgentManagedItemRequestV1"] = closedOpenAPIObject([]string{"id", "source", "itemId", "offerId", "revisionId", "targetVersion", "requestedAt", "state", "stateAt", "reason"}, map[string]any{
		"id": uuidSchema, "source": source, "itemId": uuidSchema, "offerId": uuidSchema, "revisionId": uuidSchema, "targetVersion": managedText,
		"requestedAt": timestamp, "stateAt": timestamp, "reason": nullable(reason),
		"state": map[string]any{"type": "string", "enum": []string{pkgcatalogue.RequestAwaitingApproval, pkgcatalogue.RequestAwaitingInventory, pkgcatalogue.RequestQueued, pkgcatalogue.RequestAwaitingConfirmation, pkgcatalogue.RequestConfirmed, pkgcatalogue.RequestFailed, pkgcatalogue.RequestRejected}},
	})
	schemas["AgentManagedItemV1"] = closedOpenAPIObject([]string{"itemId", "displayName", "offerId", "revisionId", "targetVersion", "approval", "requestAvailable", "request"}, map[string]any{
		"itemId": uuidSchema, "displayName": managedText, "offerId": uuidSchema, "revisionId": uuidSchema, "targetVersion": managedText,
		"approval":         map[string]any{"type": "string", "enum": []string{pkgcatalogue.ApprovalRequired, pkgcatalogue.ApprovalNotRequired}},
		"requestAvailable": map[string]any{"type": "boolean", "description": "Whether the exact selection can be requested now, not whether it will be delivered. Submission rechecks eligibility."},
		"request":          nullable(ref("AgentManagedItemRequestV1")),
	})
	schemas["AgentManagedItemsQueryV1"] = closedOpenAPIObject([]string{"schemaVersion", "localUser"}, map[string]any{
		"schemaVersion": schemaVersion, "localUser": localUser, "cursor": cursor,
		"search": map[string]any{"type": "string", "maxLength": catalogueprotocol.CatalogueV1ManagedSearchUTF8BytesMaximum, "x-maxUtf8Bytes": catalogueprotocol.CatalogueV1ManagedSearchUTF8BytesMaximum, "description": "Trimmed literal, case-insensitive title search. Omit or send blank to browse."},
	})
	schemas["AgentManagedItemsV1"] = closedOpenAPIObject([]string{"schemaVersion", "items", "nextCursor"}, map[string]any{
		"schemaVersion": schemaVersion, "nextCursor": nullable(cursor),
		"items": map[string]any{"type": "array", "maxItems": catalogueprotocol.CatalogueV1ManagedPageSizeMaximum, "items": ref("AgentManagedItemV1")},
	})
	// Managed catalogue v2 (#2901): the v1 item plus optional presentation,
	// and an optional exact category filter. Each query is answered in its own version.
	presentationText := func(limit uint64, description string) map[string]any {
		schema := text(limit)
		schema["description"] = description
		return schema
	}
	itemV2Properties := map[string]any{
		"description": presentationText(catalogueprotocol.CatalogueV1ManagedDescriptionUTF8BytesMaximum, "Administrator's plain-text description. Present only when set; trimmed, with line feeds as the only control characters."),
		"category":    presentationText(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum, "Administrator's one-line category. Present only when set; trimmed, with no control characters."),
		"iconPng": map[string]any{"type": "string", "minLength": 1, "contentEncoding": "base64", "contentMediaType": "image/png", "x-maxDecodedBytes": catalogueprotocol.CatalogueV1ManagedIconPngBytesMaximum,
			"description": fmt.Sprintf("Canonical padded base64 of a PNG at most %d pixels wide and high. Present only when set.", catalogueprotocol.CatalogueV1ManagedIconDimensionPixelsMaximum)},
	}
	for name, schema := range schemas["AgentManagedItemV1"].(map[string]any)["properties"].(map[string]any) {
		itemV2Properties[name] = schema
	}
	schemaVersionV2 := map[string]any{"const": managedCatalogueQueryV2}
	schemas["AgentManagedItemV2"] = closedOpenAPIObject([]string{"itemId", "displayName", "offerId", "revisionId", "targetVersion", "approval", "requestAvailable", "request"}, itemV2Properties)
	schemas["AgentManagedItemsQueryV2"] = closedOpenAPIObject([]string{"schemaVersion", "localUser"}, map[string]any{
		"schemaVersion": schemaVersionV2, "localUser": localUser, "cursor": cursor,
		"search":   schemas["AgentManagedItemsQueryV1"].(map[string]any)["properties"].(map[string]any)["search"],
		"category": presentationText(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum, "Lists only items whose category equals this exactly, by code point. Omit to browse every category; empty, blank or untrimmed values return 400. A cursor continues only the same category."),
	})
	schemas["AgentManagedItemsV2"] = closedOpenAPIObject([]string{"schemaVersion", "items", "nextCursor"}, map[string]any{
		"schemaVersion": schemaVersionV2, "nextCursor": nullable(cursor),
		"items": map[string]any{"type": "array", "maxItems": catalogueprotocol.CatalogueV1ManagedPageSizeMaximum, "items": ref("AgentManagedItemV2")},
	})
	schemas["AgentManagedItemRequestCreateV1"] = closedOpenAPIObject([]string{"schemaVersion", "source", "itemId", "offerId", "revisionId", "localUser"}, map[string]any{
		"schemaVersion": schemaVersion, "source": source, "itemId": uuidSchema, "offerId": uuidSchema, "revisionId": uuidSchema, "localUser": localUser,
	})
	schemas["AgentManagedItemRequestCreatedV1"] = closedOpenAPIObject([]string{"schemaVersion", "request"}, map[string]any{"schemaVersion": schemaVersion, "request": ref("AgentManagedItemRequestV1")})
	// Managed catalogue v3 (#4321): the v2 page plus licensed App Store items, and
	// the selection of one. A signed-package selection stays version 1.
	schemaVersionV3 := map[string]any{"const": managedCatalogueQueryV3}
	storeSource := map[string]any{"type": "string", "enum": []string{string(catalogueprotocol.ManagedCatalogueStoreSourceV3LicensedStore)}}
	appStoreID := map[string]any{"type": "string", "pattern": "^[1-9][0-9]*(?![\\s\\S])", "maxLength": catalogueprotocol.CatalogueV1ManagedAppStoreIDUTF8BytesMaximum, "description": "Apple's identifier, for display and support."}
	storeReason := text(catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum)
	storeReason["description"] = "A trimmed line with no ASCII control characters or DEL. Always present when on-hold or failed."
	schemas["AgentStoreItemRequestV3"] = closedOpenAPIObject([]string{"id", "source", "itemId", "offerId", "appStoreId", "requestedAt", "state", "stateAt", "reason"}, map[string]any{
		"id": uuidSchema, "source": storeSource, "itemId": uuidSchema, "offerId": uuidSchema, "appStoreId": appStoreID,
		"requestedAt": timestamp, "stateAt": timestamp, "reason": nullable(storeReason),
		"state": map[string]any{"type": "string", "enum": []string{appsbooks.StoreRequestAwaitingLicence, appsbooks.StoreRequestOnHold, appsbooks.StoreRequestQueued, appsbooks.StoreRequestAwaitingConfirmation, appsbooks.StoreRequestConfirmed, appsbooks.StoreRequestFailed}},
	})
	schemas["AgentStoreItemV3"] = closedOpenAPIObject([]string{"itemId", "displayName", "offerId", "appStoreId", "requestAvailable", "request"}, map[string]any{
		"itemId": uuidSchema, "displayName": managedText, "offerId": uuidSchema, "appStoreId": appStoreID,
		"requestAvailable": schemas["AgentManagedItemV1"].(map[string]any)["properties"].(map[string]any)["requestAvailable"],
		"request":          nullable(ref("AgentStoreItemRequestV3")),
	})
	schemas["AgentManagedItemsQueryV3"] = closedOpenAPIObject([]string{"schemaVersion", "localUser"}, map[string]any{
		"schemaVersion": schemaVersionV3, "localUser": localUser, "cursor": cursor,
		"search":   schemas["AgentManagedItemsQueryV1"].(map[string]any)["properties"].(map[string]any)["search"],
		"category": schemas["AgentManagedItemsQueryV2"].(map[string]any)["properties"].(map[string]any)["category"],
	})
	schemas["AgentManagedItemsV3"] = closedOpenAPIObject([]string{"schemaVersion", "items", "storeItems", "nextCursor"}, map[string]any{
		"schemaVersion": schemaVersionV3, "nextCursor": nullable(cursor),
		"items":      map[string]any{"type": "array", "maxItems": catalogueprotocol.CatalogueV1ManagedPageSizeMaximum, "items": ref("AgentManagedItemV2")},
		"storeItems": map[string]any{"type": "array", "maxItems": catalogueprotocol.CatalogueV1ManagedPageSizeMaximum, "items": ref("AgentStoreItemV3"), "description": "Licensed App Store apps that a group assignment makes optional. Both arrays share one page bound and one ascending itemId order."},
	})
	// Managed catalogue v4 (#406): the v3 page plus what the Mac has installed.
	// Selections keep their versions.
	schemaVersionV4 := map[string]any{"const": managedCatalogueQueryV4}
	withInstallState := func(base string) map[string]any {
		older := schemas[base].(map[string]any)
		properties := map[string]any{
			"installState": map[string]any{"type": "string", "enum": []string{observation.StateNotInstalled, observation.StateUpToDate, observation.StateUpdateAvailable, observation.StateInstalled, observation.StateUnknown},
				"description": "What the Mac's latest app inventory says of the app. up-to-date is the offered version or a newer one, installed is a version that cannot be compared, and unknown means that no recent inventory answers. requestAvailable is false for up-to-date and installed."},
			"installedVersion": presentationText(catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum, "The version the Mac reports. Present only when known, and never for not-installed or unknown."),
		}
		for name, schema := range older["properties"].(map[string]any) {
			properties[name] = schema
		}
		return closedOpenAPIObject(append([]string{"installState"}, older["required"].([]string)...), properties)
	}
	schemas["AgentManagedItemV4"] = withInstallState("AgentManagedItemV2")
	schemas["AgentStoreItemV4"] = withInstallState("AgentStoreItemV3")
	schemas["AgentManagedItemsQueryV4"] = closedOpenAPIObject([]string{"schemaVersion", "localUser"}, map[string]any{
		"schemaVersion": schemaVersionV4, "localUser": localUser, "cursor": cursor,
		"search":   schemas["AgentManagedItemsQueryV1"].(map[string]any)["properties"].(map[string]any)["search"],
		"category": schemas["AgentManagedItemsQueryV2"].(map[string]any)["properties"].(map[string]any)["category"],
	})
	schemas["AgentManagedItemsV4"] = closedOpenAPIObject([]string{"schemaVersion", "items", "storeItems", "nextCursor"}, map[string]any{
		"schemaVersion": schemaVersionV4, "nextCursor": nullable(cursor),
		"items":      map[string]any{"type": "array", "maxItems": catalogueprotocol.CatalogueV1ManagedPageSizeMaximum, "items": ref("AgentManagedItemV4")},
		"storeItems": map[string]any{"type": "array", "maxItems": catalogueprotocol.CatalogueV1ManagedPageSizeMaximum, "items": ref("AgentStoreItemV4"), "description": "Licensed App Store apps that a group assignment makes optional. Both arrays share one page bound and one ascending itemId order."},
	})
	schemas["AgentStoreItemRequestCreateV3"] = closedOpenAPIObject([]string{"schemaVersion", "source", "itemId", "offerId", "localUser"}, map[string]any{
		"schemaVersion": schemaVersionV3, "source": storeSource, "itemId": uuidSchema, "offerId": uuidSchema, "localUser": localUser,
	})
	schemas["AgentStoreItemRequestCreatedV3"] = closedOpenAPIObject([]string{"schemaVersion", "request"}, map[string]any{"schemaVersion": schemaVersionV3, "request": ref("AgentStoreItemRequestV3")})
	anyVersion := func(names ...string) map[string]any {
		out := make([]any, len(names))
		for index, name := range names {
			out[index] = ref(name)
		}
		return map[string]any{"oneOf": out}
	}
	paths[agentManagedItemsQueryPath] = map[string]any{"post": waveSixAgentOperation(fmt.Sprintf("Read the managed items an administrator offers this Mac in self-service, and the local user's latest request for each. A schemaVersion 1 query gets a version 1 page and a schemaVersion 2 query a version 2 page, which adds each item's description, category and icon and accepts a category filter. A schemaVersion 3 query gets a version 3 page, which also lists licensed App Store apps in storeItems. A schemaVersion 4 query gets a version 4 page, which adds installState and, when known, installedVersion to each item from the Mac's latest app inventory. A cursor continues only a query of its own version. Items are in ascending UUID order. Follow nextCursor until null. Each encoded JSON page is at most %d bytes in version 1, %d bytes in version 2, %d bytes in version 3 and %d bytes in version 4.", catalogueprotocol.CatalogueV1ManagedPageResponseBytesMaximum, catalogueprotocol.CatalogueV1ManagedPageV2ResponseBytesMaximum, catalogueprotocol.CatalogueV1ManagedPageV3ResponseBytesMaximum, catalogueprotocol.CatalogueV1ManagedPageV4ResponseBytesMaximum), anyVersion("AgentManagedItemsQueryV1", "AgentManagedItemsQueryV2", "AgentManagedItemsQueryV3", "AgentManagedItemsQueryV4"), anyVersion("AgentManagedItemsV1", "AgentManagedItemsV2", "AgentManagedItemsV3", "AgentManagedItemsV4"), "200")}
	create := waveSixAgentOperation("Submit the itemId, offerId and revisionId displayed from the catalogue query (Idempotency-Key required). The server queues any MDM delivery; the daemon executes nothing. Without a fresh inventory answer from the Mac a request that needs no approval is recorded as awaiting-inventory and the Mac is asked; the same local user's next submission for that selection, with a new Idempotency-Key, decides the delivery. A licensed App Store app takes a schemaVersion 3 selection with no revisionId; the Apps and Books licence and install follow from the assignment that offers it. 200 replays a submission or returns an open request for the same selection.", anyVersion("AgentManagedItemRequestCreateV1", "AgentStoreItemRequestCreateV3"), anyVersion("AgentManagedItemRequestCreatedV1", "AgentStoreItemRequestCreatedV3"), "201")
	create["responses"].(map[string]any)["200"] = map[string]any{"description": "Replayed or open request", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": anyVersion("AgentManagedItemRequestCreatedV1", "AgentStoreItemRequestCreatedV3")}}}
	create["responses"].(map[string]any)["429"] = map[string]any{"description": "The local user's request quota is spent"}
	create["responses"].(map[string]any)["404"] = map[string]any{"description": "No current offer for this item on this Mac; refresh the catalogue"}
	create["responses"].(map[string]any)["409"] = map[string]any{"description": "The displayed offer or revision is no longer current, or the request conflicts with an existing request or delivery. Refresh the catalogue before asking again."}
	paths[agentManagedItemsRequestsPath] = map[string]any{"post": create}
}
