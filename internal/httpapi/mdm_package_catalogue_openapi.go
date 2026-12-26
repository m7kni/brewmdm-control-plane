package httpapi

import (
	"encoding/base64"
	"fmt"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

// addMDMPackageCatalogueOpenAPI documents the managed package catalogue
// browser routes (#1132).
func addMDMPackageCatalogueOpenAPI(document map[string]any) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	paths := make(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	uuidSchema := map[string]any{"type": "string", "format": "uuid"}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 255}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	retiredAt := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	team := map[string]any{"type": "string", "pattern": "^[A-Z0-9]{10}$"}
	versionField := map[string]any{"type": "string", "enum": []string{"CFBundleShortVersionString", "CFBundleVersion"}, "description": "The app bundle version field inventory reports for this item."}
	patcherLimits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		panic(err)
	}
	patcherLabel := map[string]any{"type": []string{"string", "null"}, "pattern": "^[a-z0-9][a-z0-9_.-]*$", "maxLength": patcherLimits.LabelBytes}
	deliveryRoute := map[string]any{"type": "string", "enum": []string{"command", "declaration", "patcher"}, "description": "The one delivery route that owns this title: the MDM install command, an optional Apple package declaration, or the opt-in Third-Party-Patcher."}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableRef := func(name string) map[string]any {
		return map[string]any{"oneOf": []any{ref(name), map[string]any{"type": "null"}}}
	}

	minimumMacOS := map[string]any{"type": []string{"string", "null"}, "description": "Inclusive minimum macOS version declared for installation by this verified revision. Null when unknown. Does not change assignment requirements."}
	minimumMacOSSource := map[string]any{"enum": []any{"signed-distribution", nil}, "description": "The signed Distribution volume check, or null when no unambiguous minimum is recorded."}
	schemas["MDMPackageCatalogueRevisionRef"] = closedOpenAPIObject([]string{"id", "number", "targetVersion", "packageSha256", "minimumMacOS", "minimumMacOSSource"}, map[string]any{
		"minimumMacOS": minimumMacOS, "minimumMacOSSource": minimumMacOSSource,
		"id": uuidSchema, "number": map[string]any{"type": "integer", "minimum": 1}, "targetVersion": text, "packageSha256": digest,
	})
	schemas["MDMPackageCatalogueItem"] = closedOpenAPIObject([]string{"id", "displayName", "installerIdentifier", "publisherTeamId", "targetBundleIdentifier", "targetVersionField", "activeRevision", "createdAt", "retiredAt", "deliveryRoute", "patcherLabel"}, map[string]any{
		"id": uuidSchema, "displayName": text, "installerIdentifier": text, "publisherTeamId": team, "targetBundleIdentifier": text, "targetVersionField": versionField,
		"activeRevision": nullableRef("MDMPackageCatalogueRevisionRef"), "createdAt": timestamp, "retiredAt": retiredAt, "deliveryRoute": deliveryRoute, "patcherLabel": patcherLabel,
	})
	schemas["MDMPackageCatalogueCuratedReleaseSource"] = closedOpenAPIObject([]string{"discoveryUrl", "installerUrl", "token", "channel", "architectures", "updateOwner"}, map[string]any{
		"discoveryUrl": map[string]any{"type": "string", "format": "uri"},
		"installerUrl": map[string]any{"type": "string", "description": "Reviewed HTTPS installer URL or version template."},
		"token":        text, "channel": text, "updateOwner": text,
		"architectures": map[string]any{"type": "array", "items": text},
	})
	schemas["MDMPackageCatalogueNonFeedTitleFacts"] = closedOpenAPIObject([]string{"intake", "channel", "architectures", "updateOwner", "updateBehaviour", "enterpriseAlternative"}, map[string]any{
		"intake":          map[string]any{"type": "string", "enum": []string{titles.IntakePublicArchive, titles.IntakeCustomerUpload}, "description": "Manual intake: a public vendor archive or an operator-supplied package. Customer upload does not assert an entitlement requirement."},
		"channel":         map[string]any{"const": "stable", "description": "Production macOS distribution, not the vendor updater's cadence."},
		"architectures":   map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": map[string]any{"enum": []string{"arm64", "x86_64"}}},
		"updateOwner":     map[string]any{"const": titles.UpdateOwnerVendor, "description": "Expected update mechanism where enabled, not the organisation's configured policy."},
		"updateBehaviour": text, "enterpriseAlternative": text,
	})
	schemas["MDMPackageCatalogueCuratedTitle"] = closedOpenAPIObject([]string{"id", "displayName", "installerIdentifier", "publisherTeamId", "targetBundleIdentifier", "targetVersionField", "platform", "eligibilitySource", "releaseSource"}, map[string]any{
		"id": text, "displayName": text, "installerIdentifier": text, "publisherTeamId": team,
		"targetBundleIdentifier": text, "targetVersionField": versionField,
		"platform":          map[string]any{"const": titles.PlatformMacOS},
		"eligibilitySource": map[string]any{"const": titles.EligibilitySourceVerifiedInstaller, "description": "Any known minimum belongs to the exact verified installer, not to the title."},
		"releaseSource":     map[string]any{"oneOf": []any{ref("MDMPackageCatalogueCuratedReleaseSource"), map[string]any{"type": "null"}}, "description": "Null means automated curated release checks and imports are unsupported for this title."},
		"nonFeed":           ref("MDMPackageCatalogueNonFeedTitleFacts"),
	})
	admission := closedOpenAPIObject([]string{"state", "publisherTeams", "maxPackageBytes"}, map[string]any{
		"state":           map[string]any{"type": "string", "enum": []string{"available", "unavailable"}, "description": "available wherever MDM runs: the server composes package storage and Apple's built-in Developer ID trust. unavailable only for a server composed without them; nothing can be added then."},
		"publisherTeams":  map[string]any{"type": "array", "items": team, "description": "The Developer ID team identifiers the deployment trusts. Only these can be an item's publisher."},
		"maxPackageBytes": map[string]any{"type": "integer", "minimum": 0},
	})
	schemas["MDMPackageCatalogue"] = closedOpenAPIObject([]string{"admission", "items", "truncated", "curatedTitles"}, map[string]any{
		"admission":     admission,
		"curatedTitles": map[string]any{"type": "array", "items": ref("MDMPackageCatalogueCuratedTitle")},
		"items":         map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMPackageCatalogueItem")},
		"truncated":     map[string]any{"type": "boolean"},
	})
	schemas["MDMPackageCatalogueReleaseCheck"] = closedOpenAPIObject([]string{"status", "version", "checkedAt", "reason"}, map[string]any{
		"status":    map[string]any{"type": "string", "enum": []string{"observed", "failed", "unsupported"}},
		"version":   map[string]any{"type": []string{"string", "null"}, "description": "The upstream version on success, not a verified package version."},
		"checkedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "Time this attempt finished, null if the item had no matching reviewed source."},
		"reason":    map[string]any{"enum": []any{"source-unavailable", nil}, "description": "Safe reason for a failed check; never includes a URL or upstream error text."},
	})
	schemas["MDMPackageCatalogueRevision"] = closedOpenAPIObject([]string{"id", "itemId", "number", "packageSha256", "packageSize", "installerVersion", "targetVersion", "signer", "verification", "admittedAt", "admittedByUserId", "approval", "active", "sourceUrl", "retiredAt", "minimumMacOS", "minimumMacOSSource"}, map[string]any{
		"minimumMacOS": minimumMacOS, "minimumMacOSSource": minimumMacOSSource,
		"id": uuidSchema, "itemId": uuidSchema, "number": map[string]any{"type": "integer", "minimum": 1},
		"packageSha256": digest, "packageSize": map[string]any{"type": "integer", "minimum": 1},
		"installerVersion": text, "targetVersion": map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "The selected app bundle version read from the signed package; the version fresh inventory must report."},
		"signer": closedOpenAPIObject([]string{"teamId", "commonName", "leafSha256"}, map[string]any{"teamId": team, "commonName": map[string]any{"type": "string", "maxLength": 255}, "leafSha256": digest}),
		"verification": closedOpenAPIObject([]string{"tocChecksum", "policyVersion", "verifierVersion", "verifiedAt", "revocation", "signingTime"}, map[string]any{
			"tocChecksum": map[string]any{"type": "string", "enum": []string{"sha1", "sha256", "sha512"}}, "policyVersion": text, "verifierVersion": text, "verifiedAt": timestamp,
			"revocation":  map[string]any{"type": "string", "enum": []string{"not-checked"}, "description": "The verifier has no network access and does not check revocation."},
			"signingTime": map[string]any{"type": "string", "enum": []string{"not-asserted"}, "description": "The package signature carries no signing time; the chain was valid at verifiedAt."},
		}),
		"admittedAt": timestamp, "admittedByUserId": uuidSchema,
		"approval": map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"at", "byUserId"}, map[string]any{"at": timestamp, "byUserId": uuidSchema}), map[string]any{"type": "null"}}},
		"active":   map[string]any{"type": "boolean"}, "retiredAt": retiredAt,
		"sourceUrl": map[string]any{"type": []string{"string", "null"}, "format": "uri", "maxLength": 2048,
			"description": "The versioned vendor HTTPS URL the revision was imported from; a Mac fetches the revision there and checks packageSha256. Null when the revision has no stable vendor URL: it waits for hosted delivery."},
		"archiveSource": closedOpenAPIObject([]string{"downloadOrigin", "requestedUrlSha256", "archiveSha256"}, map[string]any{
			"downloadOrigin":     map[string]any{"type": "string", "format": "uri", "description": "HTTPS origin that returned the ZIP, without its path or query. Present only on a first admission from a ZIP with recorded provenance."},
			"requestedUrlSha256": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the originally requested URL, not the redirect target."},
			"archiveSha256":      map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the received ZIP, not the inner package or a delivery pin."},
		}),
	})
	schemas["MDMPackageCataloguePresentation"] = closedOpenAPIObject([]string{}, cataloguePresentationProperties())
	itemScript := map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"scriptId", "name", "approvedRevision", "latestRevision", "state"}, map[string]any{
		"scriptId": uuidSchema, "name": text,
		"approvedRevision": map[string]any{"type": "integer", "minimum": 1, "description": "The only revision that may run."},
		"latestRevision":   map[string]any{"type": "integer", "minimum": 1},
		"state":            map[string]any{"type": "string", "enum": []string{pkgcatalogue.ScriptApproved, pkgcatalogue.ScriptChanged, pkgcatalogue.ScriptArchived}, "description": "changed means a newer revision exists and archived means the script was withdrawn. Nothing is sent to a Mac in either state."},
	}), map[string]any{"type": "null"}}}
	schemas["MDMPackageCatalogueItemScripts"] = closedOpenAPIObject([]string{"preInstall", "postInstall", "uninstall"}, map[string]any{"preInstall": itemScript, "postInstall": itemScript, "uninstall": itemScript})
	schemas["MDMPackageCatalogueItemDetail"] = closedOpenAPIObject([]string{"item", "revisions", "nextRevisionsBefore", "promotions", "promotionsTruncated"}, map[string]any{
		"item":                ref("MDMPackageCatalogueItem"),
		"presentation":        ref("MDMPackageCataloguePresentation"),
		"scripts":             map[string]any{"allOf": []any{ref("MDMPackageCatalogueItemScripts")}, "description": "Absent when no script is attached."},
		"revisions":           map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMPackageCatalogueRevision")},
		"nextRevisionsBefore": map[string]any{"type": []string{"integer", "null"}, "minimum": 1, "description": "Pass as revisionsBefore for the next older page; null when there is none."},
		"promotions": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": closedOpenAPIObject([]string{"revisionId", "previousRevisionId", "promotedAt", "promotedByUserId"}, map[string]any{
			"revisionId": uuidSchema, "previousRevisionId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "promotedAt": timestamp, "promotedByUserId": uuidSchema,
		})},
		"promotionsTruncated": map[string]any{"type": "boolean"},
	})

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
	noteFor := func(capability string) string {
		return "Requires a credential-backed browser session holding " + capability + ", the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for " + capability + " (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use."
	}
	freshNote, softwareNote := noteFor("operations.create"), noteFor("software.manage")

	paths[mdmPackageCataloguePath] = map[string]any{"get": operation("Read the managed package catalogue",
		fmt.Sprintf("Requires a browser session holding fleet.read. Returns whether package admission is enabled on this deployment, the publisher teams it trusts, and the catalogue items by display name, at most %d. If search is supplied, only matching items count towards the limit or truncation.", limits.PageItems),
		"fleet.read", []map[string]any{{"name": "search", "in": "query", "required": false,
			"description": "Trimmed, literal, case-insensitive substring on the display name, installer identifier, app bundle identifier or item ID. Omit or send blank to browse.",
			"schema":      map[string]any{"type": "string", "maxLength": limits.CursorUTF8Bytes, "x-maxUtf8Bytes": limits.CursorUTF8Bytes}}},
		map[string]any{"200": jsonResponse("Catalogue", "MDMPackageCatalogue")}, readErrors)}

	createItem := operation("Add a catalogue item",
		softwareNote+" The publisher must be one of the trusted publisherTeams. No two items manage the same installer identifier or target bundle: the same item again returns it with 200, any other item holding either is 409. 503 while admission is unavailable. Appends mdm.package-catalogue.item-created.",
		"software.manage", nil, map[string]any{"201": jsonResponse("Created", "MDMPackageCatalogueItem"), "200": jsonResponse("The same item already exists", "MDMPackageCatalogueItem")}, writeErrors)
	createItem["requestBody"] = jsonBody(closedOpenAPIObject([]string{"displayName", "installerIdentifier", "publisherTeamId", "targetBundleIdentifier", "targetVersionField"}, map[string]any{
		"displayName": text, "installerIdentifier": text, "publisherTeamId": team, "targetBundleIdentifier": text, "targetVersionField": versionField,
	}))
	paths[mdmPackageCatalogueItemsPath] = map[string]any{"post": createItem}

	binary := map[string]any{"type": "string", "format": "binary"}
	optionalVersion := map[string]any{"type": "string", "description": "Empty if this version field was not reported in signed metadata."}
	schemas["MDMPackageInspection"] = closedOpenAPIObject([]string{"installerIdentifier", "publisherTeamId", "packageSha256", "bundles"}, map[string]any{
		"installerIdentifier": text, "publisherTeamId": team, "packageSha256": digest,
		"bundles": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"bundleIdentifier", "shortVersion", "buildVersion"}, map[string]any{
			"bundleIdentifier": text, "shortVersion": optionalVersion, "buildVersion": optionalVersion,
		})},
	})
	refusal := map[string]any{"description": "Package refused", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"error", "reason"}, map[string]any{
		"error": map[string]any{"const": "package-refused"}, "reason": map[string]any{"type": "string", "enum": []string{"format", "integrity", "signature", "trust", "publisher", "identity", "target", "size", "declared-digest"}},
	})}}}
	inspect := operation("Inspect a signed package before adding it", softwareNote+" Checks the full archive, installer signature, trust and publisher policy before returning bundles, versions and the package digest. Does not store a package or create an item. An unreadable or ambiguous inventory target is refused.",
		"software.manage", nil, map[string]any{"200": jsonResponse("Verified preview", "MDMPackageInspection"), "422": refusal}, writeErrors)
	inspect["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/octet-stream": map[string]any{"schema": binary}}}
	paths[mdmPackageCatalogueInspectionPath] = map[string]any{"post": inspect}
	intake := operation("Add an item from verified package bytes", softwareNote+" Send the metadata part as a JSON string followed by the same package bytes. The server rechecks the digest, trust and chosen inventory field before creating the item and its first unapproved revision together.",
		"software.manage", nil, map[string]any{"201": jsonResponse("Added", "MDMPackageCatalogueItem"), "200": jsonResponse("Already added", "MDMPackageCatalogueItem"), "422": refusal}, writeErrors)
	intake["requestBody"] = map[string]any{"required": true, "content": map[string]any{"multipart/form-data": map[string]any{"schema": closedOpenAPIObject([]string{"metadata", "package"}, map[string]any{
		"metadata": map[string]any{"type": "string", "contentMediaType": "application/json", "contentSchema": closedOpenAPIObject([]string{"displayName", "targetBundleIdentifier", "targetVersionField", "packageSha256"}, map[string]any{
			"displayName": text, "targetBundleIdentifier": text, "targetVersionField": versionField, "packageSha256": digest,
		})}, "package": binary,
	})}}}
	paths[mdmPackageCatalogueIntakePath] = map[string]any{"post": intake}

	schemas["MDMDefinitionsPackage"] = closedOpenAPIObject([]string{"itemId", "revisionId", "number", "installerIdentifier", "installerVersion", "publisherTeamId", "signerCommonName", "packageSha256", "packageSize", "admittedAt", "admittedByUserId", "approval", "current"}, map[string]any{
		"itemId": uuidSchema, "revisionId": uuidSchema, "number": map[string]any{"type": "integer", "minimum": 1},
		"installerIdentifier": text, "installerVersion": text, "publisherTeamId": team, "signerCommonName": map[string]any{"type": "string", "maxLength": 255},
		"packageSha256": digest, "packageSize": map[string]any{"type": "integer", "minimum": 1}, "admittedAt": timestamp, "admittedByUserId": uuidSchema,
		"approval": map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"at", "byUserId"}, map[string]any{"at": timestamp, "byUserId": uuidSchema}), map[string]any{"type": "null"}}},
		"current":  map[string]any{"type": "boolean", "description": "Whether the package holds exactly the files under review now. One that does not is never sent."},
	})
	schemas["MDMDefinitions"] = closedOpenAPIObject([]string{"admission", "source", "files", "packages", "truncated"}, map[string]any{
		"admission": admission,
		"source":    map[string]any{"type": "string", "format": "uri", "description": "The pinned upstream source the files were reviewed from."},
		"files": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"path", "size", "sha256"}, map[string]any{
			"path": map[string]any{"type": "string", "description": "The full path the package must install."}, "size": map[string]any{"type": "integer", "minimum": 1}, "sha256": digest,
		})},
		"packages":  map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMDefinitionsPackage")},
		"truncated": map[string]any{"type": "boolean"},
	})
	admitDefinitions := operation("Upload an App Auto-Patch definitions package",
		softwareNote+" The body is a signed flat package, streamed. The archive, signature, trust and publisher checks are those of any catalogue package. Its payload must also install exactly the reviewed files: the same full paths and bytes, owned by root:wheel, writable only by root, with the updater script executable, and no script, app, link or other file. Refusal reason target means the payload differs. Records an unapproved revision that sends nothing. The same bytes return the existing revision with 200. An installer identifier that belongs to a live app is 409. A retired item does not count. Appends mdm.package-catalogue.item-created for a new identifier and mdm.package-catalogue.revision-admitted.",
		"software.manage", []map[string]any{{"name": "Content-Digest", "in": "header", "required": false, "schema": map[string]any{"type": "string", "pattern": "^sha-256=:[A-Za-z0-9+/]{43}=:$"}}},
		map[string]any{"201": jsonResponse("Admitted", "MDMDefinitionsPackage"), "200": jsonResponse("The same bytes are already recorded", "MDMDefinitionsPackage"), "422": refusal}, writeErrors)
	admitDefinitions["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/octet-stream": map[string]any{"schema": binary}}}
	paths[mdmPackageCatalogueDefinitionsPath] = map[string]any{
		"get": operation("Read App Auto-Patch definitions packages",
			fmt.Sprintf("Requires fleet.read. Returns the files a definitions package must install and the packages admitted so far, newest first, at most %d. These packages never appear in the app catalogue.", limits.PageItems),
			"fleet.read", nil, map[string]any{"200": jsonResponse("Reviewed files and packages", "MDMDefinitions")}, readErrors),
		"post": admitDefinitions,
	}
	approveDefinitions := operation("Approve an App Auto-Patch definitions package",
		softwareNote+" Names the exact revision and its digest; another digest is 409, and so is a package that no longer holds the files under review. Approving an approved package returns it unchanged. An App Auto-Patch assignment recorded afterwards uses the newest approved package. An earlier assignment must be recorded again. Appends mdm.package-catalogue.revision-approved.",
		"software.manage", []map[string]any{pathID("itemId"), pathID("revisionId")}, map[string]any{"200": jsonResponse("Approved", "MDMDefinitionsPackage")}, writeErrors)
	approveDefinitions["requestBody"] = jsonBody(closedOpenAPIObject([]string{"packageSha256"}, map[string]any{"packageSha256": digest}))
	paths[mdmPackageCatalogueDefinitionApprovalPath] = map[string]any{"post": approveDefinitions}

	schemas["MDMPackageCatalogueInstallReceipt"] = closedOpenAPIObject([]string{"id", "commandUuid", "manifestUrl", "bundleIdentifier", "expectedVersion", "state", "requestedAt"}, map[string]any{
		"id": uuidSchema, "commandUuid": map[string]any{"type": "string", "description": "Empty while the package waits for a script."}, "manifestUrl": map[string]any{"type": "string", "description": "Empty while the package waits for a script."},
		"bundleIdentifier": text, "expectedVersion": text, "requestedAt": timestamp,
		"state": map[string]any{"type": "string", "enum": []string{"pending", appinstall.StateWaitingForScript}, "description": "waiting-for-script means nothing was sent: the item's pre-install script must pass on the Mac first. The delivery then takes this id."},
	})
	key := mdmApplicationIdempotencyParameter()
	key["required"] = true
	key["description"] = "One key per browser submission. Retrying the same selection returns the original receipt, even after a promotion. Reuse for a different request returns 409."
	install := operation("Install an approved catalogue revision on one Mac",
		"Requires a fresh browser session with operations.create (the paired cookies and CSRF header, and same-origin Fetch Metadata and Origin) or a full-access Owner or Admin agent credential, which installs with its issuer's authority. The Mac needs issued install and installed-application query rights. Without revisionId the server uses the item's currently promoted approved release. The server decides all package metadata and queues one enterprise application delivery, not a standing assignment. An item whose delivery route is not command is 409 with error delivery-route. The item's scripts run around the install as they do for an assignment, with one try each. With a pre-install script the receipt says waiting-for-script and the package goes only after the script exits 0; follow it at mac-requests. A script that needs approval again is 409 script-approval-needed and a Mac that cannot run scripts is 409 script-agent-needed. A second install while one is open is 409. A Mac below the macOS minimum that the package names is 409 with error os-below-minimum, and one whose macOS version is not known is 409 with error os-inventory-unavailable. The receipt does not prove installation; read the enrolment's application deliveries for acknowledgement and inventory verification.",
		"operations.create", []map[string]any{pathID("itemId"), key}, map[string]any{"202": jsonResponse("Queued", "MDMPackageCatalogueInstallReceipt")}, writeErrors)
	install["requestBody"] = jsonBody(closedOpenAPIObject([]string{"enrolmentId"}, map[string]any{"enrolmentId": uuidSchema, "revisionId": uuidSchema}))
	paths[mdmPackageCatalogueInstallPath] = map[string]any{"post": install}

	uninstall := operation("Uninstall a catalogue item from one Mac",
		softwareNote+" Runs the item's approved uninstall script on the Mac as root, once. Nothing else uninstalls: withdrawing an assignment or an offer, or retiring the item, leaves the app in place. The script exiting 0 is not proof; the uninstall is done when later inventory does not list the app. Follow it at mac-requests. While an uninstall is open on the Mac, asking again returns it. An item with no uninstall script is 409 uninstall-script-missing, and a Mac that an assignment of the item covers is 409 assigned. A script that needs approval again is 409 script-approval-needed and a Mac that cannot run scripts is 409 script-agent-needed. An open install on the Mac is 409. Appends managed-script.run-requested.",
		"software.manage", []map[string]any{pathID("itemId")}, map[string]any{"202": jsonResponse("Asked", "MDMPackageCatalogueMacRequest")}, writeErrors)
	uninstall["requestBody"] = jsonBody(closedOpenAPIObject([]string{"enrolmentId"}, map[string]any{"enrolmentId": uuidSchema}))
	paths[mdmPackageCatalogueUninstallPath] = map[string]any{"post": uninstall}

	paths[mdmPackageCatalogueItemPath] = map[string]any{"get": operation("Read a catalogue item and its revision history",
		fmt.Sprintf("Requires a browser session holding fleet.read. Revisions newest first, at most %d; pass nextRevisionsBefore as revisionsBefore for older ones. Promotions newest first.", limits.PageItems),
		"fleet.read", []map[string]any{pathID("itemId"), {"name": "revisionsBefore", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1}}},
		map[string]any{"200": jsonResponse("Item", "MDMPackageCatalogueItemDetail")}, readErrors)}

	setPresentation := operation("Replace catalogue item presentation",
		freshNote+" Omitted fields are cleared. This does not change installer identity, approved revisions or offer eligibility.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Saved presentation", "MDMPackageCataloguePresentation")}, writeErrors)
	setPresentation["requestBody"] = jsonBody(ref("MDMPackageCataloguePresentation"))
	paths[mdmPackageCataloguePresentationPath] = map[string]any{"post": setPresentation}

	renameItem := operation("Rename a catalogue item",
		freshNote+" Changes only the display name, with the same name validation as create. Installer, publisher, inventory target, revisions, assignments and approval are unchanged. A change appends mdm.package-catalogue.item-renamed. Repeating the current name returns the item without appending another event.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Catalogue item", "MDMPackageCatalogueItem")},
		map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found"})
	renameItem["requestBody"] = jsonBody(closedOpenAPIObject([]string{"displayName"}, map[string]any{"displayName": text}))
	paths[mdmPackageCatalogueRenamePath] = map[string]any{"post": renameItem}

	setDeliveryRoute := operation("Select the delivery route that owns a catalogue item",
		freshNote+" One route owns each title. command delivers with the MDM install command: standing assignments, one-off installs and Self Service requests. declaration publishes an optional Apple package declaration to a selected supervised Mac. patcher reserves the item for App Auto-Patch without enabling the provider or assigning a Mac. BrewMDM queues no native install command or declaration for the item. Every other route refuses the item with 409 delivery-route. A change is refused with 409 delivery-route-held while the item has a live standing assignment, self-service offer or reserved, active or stopping patcher title claim. Reserving the item for patching also waits while a sent native catalogue install is in progress or still being verified. A change is refused with 409 scripts-attached while scripts are attached. Withdrawal uninstalls nothing and does not recall a delivery already sent. A change appends mdm.package-catalogue.delivery-route-changed. Selecting the current route returns the item without appending another event.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Catalogue item", "MDMPackageCatalogueItem")}, writeErrors)
	setDeliveryRoute["responses"].(map[string]any)["409"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
		ownerErrorBodyOpenAPI("invalid-state"),
		closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": []string{"delivery-route-held", "scripts-attached"}}}),
	}}}}
	setDeliveryRoute["requestBody"] = jsonBody(closedOpenAPIObject([]string{"deliveryRoute"}, map[string]any{"deliveryRoute": deliveryRoute}))
	paths[mdmPackageCatalogueDeliveryRoutePath] = map[string]any{"post": setDeliveryRoute}

	scriptChoice := map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"scriptId", "revision"}, map[string]any{
		"scriptId": uuidSchema, "revision": map[string]any{"type": "integer", "minimum": 1, "description": "The exact revision this approves. It must be the script's latest."},
	}), map[string]any{"type": "null"}}}
	setScripts := operation("Attach library scripts to a catalogue item",
		softwareNote+" Also needs fleet-wide scripts.manage (with scripts.run and fleet.read) on the same role assignment. Replaces all three scripts: null detaches one. preInstall runs on a Mac before its package is sent, and the package is sent only after the script exits 0. postInstall runs after inventory shows the wanted version, for packages sent while it was attached. uninstall runs only when someone asks for an uninstall on one Mac. Naming a script approves that exact revision. When the script is revised or archived, nothing is sent until someone approves its new revision or detaches it. Only the command route runs scripts: another route is 409 delivery-route. A revision that is not the latest is 409 script-changed. An archived script, a custom attribute's script, one that does not run as root or one that current rules refuse is 409 script-unavailable. The scripts also run around one-off and self-service installs. While scripts are attached, a route change is 409 scripts-attached, because on the other routes the Mac installs without asking BrewMDM first. A change appends mdm.package-catalogue.scripts-changed. Repeating the current choice appends nothing.",
		"software.manage", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Attached scripts", "MDMPackageCatalogueItemScripts")}, writeErrors)
	setScripts["responses"].(map[string]any)["409"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
		ownerErrorBodyOpenAPI("invalid-state"),
		closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": []string{"delivery-route", "script-changed", "script-unavailable"}}}),
	}}}}
	setScripts["requestBody"] = jsonBody(closedOpenAPIObject([]string{"preInstall", "postInstall", "uninstall"}, map[string]any{"preInstall": scriptChoice, "postInstall": scriptChoice, "uninstall": scriptChoice}))
	paths[mdmPackageCatalogueScriptsPath] = map[string]any{"post": setScripts}

	setPatcherLabel := operation("Map a patcher label to a catalogue item",
		freshNote+" A label requires the patcher delivery route. Neither thirdpartypatcher nor appautopatch can manage itself. Send null to clear the mapping on any route. A live item must have exclusive use of its label. A reserved, active or stopping claim prevents changes. A change appends mdm.package-catalogue.patcher-label-changed. This does not assign software or start a rollout.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Catalogue item", "MDMPackageCatalogueItem")}, writeErrors)
	setPatcherLabel["responses"].(map[string]any)["409"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
		ownerErrorBodyOpenAPI("invalid-state"),
		closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": []string{"delivery-route", "delivery-route-held"}}}),
	}}}}
	setPatcherLabel["requestBody"] = jsonBody(closedOpenAPIObject([]string{"patcherLabel"}, map[string]any{"patcherLabel": patcherLabel}))
	paths[mdmPackageCataloguePatcherLabelPath] = map[string]any{"post": setPatcherLabel}

	empty := closedOpenAPIObject([]string{}, map[string]any{})
	nullableText := map[string]any{"type": []string{"string", "null"}}
	schemas["MDMPackageCatalogueReleaseSourceSaved"] = empty
	schemas["MDMPackageCatalogueReleaseSourceStatus"] = closedOpenAPIObject([]string{"customHost", "checks"}, map[string]any{
		"customHost": nullableText,
		"checks": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": closedOpenAPIObject([]string{"id", "sourceHost", "trigger", "checkedAt", "status", "version", "reason", "revisionId"}, map[string]any{
			"id": uuidSchema, "sourceHost": text, "checkedAt": timestamp,
			"trigger": map[string]any{"enum": []string{"manual", "scheduled"}}, "status": map[string]any{"enum": []string{"observed", "failed"}},
			"version": nullableText, "reason": map[string]any{"enum": []any{"source-unavailable", "source-address", "unsupported", nil}},
			"revisionId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		})},
	})
	readReleaseSource := operation("Read the release source and recent checks",
		"Shows source hosts, not full URLs. An upstream observation without a revision ID is metadata, not a verified installer.",
		"fleet.read", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Release source and checks", "MDMPackageCatalogueReleaseSourceStatus")}, readErrors)
	setReleaseSource := operation("Save or clear a custom HTTPS release source",
		softwareNote+" This is an on-demand installer URL for an item without a reviewed source. An empty sourceUrl clears the source. A digest, when supplied, pins the signed PKG bytes. Saving does not fetch or approve the installer. Stage from the saved source using the revisions operation.",
		"software.manage", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Source saved or cleared", "MDMPackageCatalogueReleaseSourceSaved")}, writeErrors)
	setReleaseSource["requestBody"] = jsonBody(closedOpenAPIObject([]string{"sourceUrl"}, map[string]any{
		"sourceUrl": map[string]any{"type": "string", "maxLength": 2048, "pattern": "^(https://|$)"}, "packageSha256": digest,
	}))
	paths[mdmPackageCatalogueReleaseSourcePath] = map[string]any{"get": readReleaseSource, "post": setReleaseSource}

	checkRelease := operation("Check a reviewed upstream release",
		"Requires operations.create. The server selects a reviewed source by exact item identity and fetches only its metadata. Records an observation or a failed check, or returns unsupported if no source matches. No package is downloaded, staged, approved or promoted. No URLs or credentials are accepted in the request.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{
			"200": jsonResponse("Release observation", "MDMPackageCatalogueReleaseCheck"),
			"429": map[string]any{"description": "All vendor fetch slots are occupied", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"const": "import-busy"}})}}},
		}, readErrors)
	checkRelease["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{}))
	paths[mdmPackageCatalogueReleaseCheckPath] = map[string]any{"post": checkRelease}

	upload := operation("Upload or import a package revision",
		softwareNote+" With Content-Type application/json the body names sourceUrl, an HTTPS vendor URL, and optionally packageSha256: the server fetches it (at most five HTTPS redirects, public addresses only, a host name of ASCII letters, digits, dots and hyphens, at least 2 MiB/s on average after 30 seconds). The response may be a flat PKG or a ZIP containing exactly one regular PKG; packageSha256 names the PKG bytes, never the ZIP. A failed fetch returns 422 source-unavailable, stores nothing and appends a revision-refused event (reason source-unavailable, or source-address for a non-public address). At most two imports run at once; another is 429 import-busy. The final URL is recorded as the revision's sourceUrl only for a directly fetched PKG, when it has no query and names the verified version. A PKG from a ZIP uses hosted delivery; archiveSource records the origin and fingerprints of the wrapper separately. DMGs are not supported. Alternatively, a JSON body containing only curatedTitleId checks the reviewed metadata source for the matching item, then imports the reviewed installer only if its signed app version matches. Neither import approves nor promotes a revision. With Content-Type application/octet-stream the body is the flat package, streamed. Authority is checked before any byte is read. The server verifies the archive's table of contents digest, its signature, the certificate chain to the deployment's trust roots as a Developer ID Installer of the item's publisher team, every archived file digest, the installer identifier and the selected app bundle version; only then are the exact bytes stored and recorded. The same bytes return the existing revision with 200; changed bytes are a new revision with 201. A refused package is 422 with a closed reason and stores nothing. An optional Content-Digest (sha-256) must match the received bytes. Appends one mdm.package-catalogue.revision-admitted or revision-refused audit event.",
		"software.manage", []map[string]any{pathID("itemId"), {"name": "Content-Digest", "in": "header", "required": false, "schema": map[string]any{"type": "string", "pattern": "^sha-256=:[A-Za-z0-9+/]{43}=:$"}}},
		map[string]any{
			"201": jsonResponse("Admitted", "MDMPackageCatalogueRevision"), "200": jsonResponse("The same bytes are already this revision", "MDMPackageCatalogueRevision"),
			"422": map[string]any{"description": "Package refused, or its vendor URL unavailable", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
				map[string]any{"type": "object", "required": []string{"error", "reason"}, "properties": map[string]any{
					"error":  map[string]any{"const": "package-refused"},
					"reason": map[string]any{"type": "string", "enum": []string{"format", "integrity", "signature", "trust", "publisher", "identity", "target", "size", "declared-digest"}},
				}},
				map[string]any{"type": "object", "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"const": "source-unavailable"}}},
			}}}}},
			"429": map[string]any{"description": "The server is already importing as many vendor URLs as it allows at once", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
				"type": "object", "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"const": "import-busy"}},
			}}}},
		}, writeErrors)
	upload["requestBody"] = map[string]any{"required": true, "content": map[string]any{
		"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}},
		"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
			closedOpenAPIObject([]string{"sourceUrl"}, map[string]any{
				"sourceUrl": map[string]any{"type": "string", "format": "uri", "maxLength": 2048, "pattern": "^https://"}, "packageSha256": digest,
			}),
			closedOpenAPIObject([]string{"curatedTitleId"}, map[string]any{
				"curatedTitleId": map[string]any{"type": "string", "description": "Check the reviewed source and stage a package only if its signed target version matches the discovered version. The item must match the reviewed title's identity. Does not approve or promote."},
			}),
			closedOpenAPIObject([]string{"savedSource"}, map[string]any{
				"savedSource": map[string]any{"const": true, "description": "Fetch and stage a package using the item's saved custom source. Does not approve or promote."},
			}),
		}}},
	}}
	paths[mdmPackageCatalogueRevisionPath] = map[string]any{"post": upload}

	approve := operation("Approve a package revision",
		softwareNote+" Names the exact revision and its digest; another digest is 409. Approving an approved revision returns it unchanged. Approval does not change the active revision. Appends mdm.package-catalogue.revision-approved.",
		"software.manage", []map[string]any{pathID("itemId"), pathID("revisionId")}, map[string]any{"200": jsonResponse("Approved", "MDMPackageCatalogueRevision")}, writeErrors)
	approve["requestBody"] = jsonBody(closedOpenAPIObject([]string{"packageSha256"}, map[string]any{"packageSha256": digest}))
	paths[mdmPackageCatalogueApprovalPath] = map[string]any{"post": approve}

	retireItem := operation("Retire a catalogue item",
		freshNote+" Stops new deployment for all revisions and cancels pending installs. Previously dispatched work can still finish. Does not uninstall software or erase catalogue history.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Retired item", "MDMPackageCatalogueItem")}, writeErrors)
	retireItem["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{}))
	paths[mdmPackageCatalogueRetireItemPath] = map[string]any{"post": retireItem}

	retireRevision := operation("Retire a catalogue revision",
		freshNote+" Confirms the exact digest. Cancels pending installs for this revision and clears the active pointer only if it names this revision. Followers wait for a later explicit promotion; nothing is uninstalled.",
		"operations.create", []map[string]any{pathID("itemId"), pathID("revisionId")}, map[string]any{"200": jsonResponse("Retired revision", "MDMPackageCatalogueRevision")}, writeErrors)
	retireRevision["requestBody"] = jsonBody(closedOpenAPIObject([]string{"packageSha256"}, map[string]any{"packageSha256": digest}))
	paths[mdmPackageCatalogueRetireRevisionPath] = map[string]any{"post": retireRevision}

	promote := operation("Promote an approved revision",
		softwareNote+" Makes the named approved revision the item's active revision in one transaction and records the promotion. An unapproved revision or another digest is 409. Promoting the active revision returns the item unchanged. Appends mdm.package-catalogue.revision-promoted.",
		"software.manage", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Promoted", "MDMPackageCatalogueItem")}, writeErrors)
	promote["requestBody"] = jsonBody(closedOpenAPIObject([]string{"revisionId", "packageSha256"}, map[string]any{"revisionId": uuidSchema, "packageSha256": digest}))
	paths[mdmPackageCataloguePromotePath] = map[string]any{"post": promote}

	paths[mdmPackageCataloguePackagePath] = map[string]any{"get": operation("Download a revision's exact package bytes",
		"Requires a browser session holding fleet.read. Serves the stored bytes of the revision after checking them whole against the recorded size and SHA-256, as an attachment with Content-Digest. A missing or damaged object is 503, never other bytes. This is an operator read-back, not a device delivery route.",
		"fleet.read", []map[string]any{pathID("itemId"), pathID("revisionId")},
		map[string]any{"200": map[string]any{"description": "Package bytes", "content": map[string]any{"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}}, readErrors)}
	addMDMPackageCatalogueAssignmentOpenAPI(paths, schemas, operation, pathID, jsonBody, jsonResponse, freshNote, readErrors, writeErrors)
	addBrowserSessionPaths(document, paths)

	// Script output checks the session without requiring Fetch Metadata.
	document["paths"].(map[string]any)[mdmPackageCatalogueStepOutputPath] = map[string]any{"get": operation("Read what a package script printed",
		"Requires fleet.read and scripts.run. Returns what the Mac reported for one step, with values masked on the Mac by name. 404 when the Mac sent no result, or when the output has expired.",
		"fleet.read", []map[string]any{pathID("itemId"), pathID("stepId")}, map[string]any{"200": jsonResponse("Script output", "MDMPackageCatalogueScriptOutput")}, readErrors)}
}

// addMDMPackageCatalogueAssignmentOpenAPI documents standing assignments,
// their status and reconciliation (#1132 AC4, AC5).
func addMDMPackageCatalogueAssignmentOpenAPI(paths, schemas map[string]any,
	operation func(string, string, string, []map[string]any, map[string]any, map[string]string) map[string]any,
	pathID func(string) map[string]any, jsonBody func(map[string]any) map[string]any, jsonResponse func(string, string) map[string]any,
	freshNote string, readErrors, writeErrors map[string]string,
) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	catalogueLimits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		panic(err)
	}
	uuidSchema := map[string]any{"type": "string", "format": "uuid"}
	nullableUUID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	nullableTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 255}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	targetKind := map[string]any{"type": "string", "enum": []string{"enrolment", "group"}}
	policy := map[string]any{"type": "string", "enum": []string{pkgcatalogue.PolicyFixed, pkgcatalogue.PolicyFollowApproved}, "description": "fixed pins revisionId; follow-approved follows the item's active (approved, promoted) revision."}
	osVersion := map[string]any{"type": "string", "pattern": fmt.Sprintf(`^[0-9]{1,%d}(\.[0-9]{1,%d}){0,%d}$`, catalogueLimits.VersionComponentDigits, catalogueLimits.VersionComponentDigits, catalogueLimits.VersionComponents-1)}
	mode := map[string]any{"type": "string", "enum": []string{pkgcatalogue.ModeRequired, pkgcatalogue.ModeUpdateOnly}, "default": pkgcatalogue.ModeRequired}
	delay := map[string]any{"type": "integer", "minimum": 0, "maximum": catalogueLimits.UpdateTimingDays, "default": 0, "description": "Elapsed days from approval of a pin or latest promotion of a followed release."}
	deadline := map[string]any{"type": "integer", "minimum": 0, "maximum": catalogueLimits.UpdateTimingDays, "default": 0, "description": "Elapsed days from the first actionable update observed by reconciliation. Zero means no deadline. A later release does not restart this clock."}
	states := []string{pkgcatalogue.StateConflict, pkgcatalogue.StateNoRevision, pkgcatalogue.StateIneligible, pkgcatalogue.StateQueued, pkgcatalogue.StateAcknowledged,
		pkgcatalogue.StateVerified, pkgcatalogue.StateNotVerified, pkgcatalogue.StateAwaitingInventory, pkgcatalogue.StateInstallPending, pkgcatalogue.StateUpdatePending,
		pkgcatalogue.StateRetryPending, pkgcatalogue.StateRetryExhausted, pkgcatalogue.StateOtherDelivery, pkgcatalogue.StateNewerInstalled, pkgcatalogue.StateIncomparable,
		pkgcatalogue.StateWaitingPrerequisite, pkgcatalogue.StateNotInstalledUpdateOnly, pkgcatalogue.StateWaitingRelease, pkgcatalogue.StateWaitingProcessEvidence, pkgcatalogue.StateWaitingAppClose}
	reasons := []string{pkgcatalogue.IneligibleEnrolmentAbsent, pkgcatalogue.IneligibleEnrolmentDisabled, pkgcatalogue.IneligibleUserChannel, pkgcatalogue.IneligiblePlatform,
		pkgcatalogue.IneligibleRights, pkgcatalogue.IneligibleGeneration, pkgcatalogue.IneligibleQueueRefused, pkgcatalogue.IneligibleUpdateOwner}
	// A revision with no vendor URL waits for hosted delivery (#1606).
	states = append(states, pkgcatalogue.StateAwaitingHostedDelivery)
	states = append(states, pkgcatalogue.StatePreinstallPending, pkgcatalogue.StatePreinstallFailed, pkgcatalogue.StatePostinstallPending,
		pkgcatalogue.StatePostinstallFailed, pkgcatalogue.StateScriptApproval, pkgcatalogue.StateScriptAgent)
	stage := map[string]any{"type": "string", "enum": []string{pkgcatalogue.StagePreInstall, pkgcatalogue.StagePostInstall, pkgcatalogue.StageUninstall}}
	stepStates := []string{pkgcatalogue.StepWaiting, pkgcatalogue.StepSent, pkgcatalogue.StepPassed, pkgcatalogue.StepNotIssued, pkgcatalogue.StepFailed, pkgcatalogue.StepTimedOut,
		pkgcatalogue.StepSignalled, pkgcatalogue.StepInterrupted, pkgcatalogue.StepInterpreterUnavailable, pkgcatalogue.StepStartFailed, pkgcatalogue.StepNoResult}
	schemas["MDMPackageCatalogueScriptStep"] = closedOpenAPIObject([]string{"id", "stage", "scriptId", "scriptRevision", "state", "exitCode", "queuedAt", "endedAt", "retryable"}, map[string]any{
		"id": uuidSchema, "stage": stage, "scriptId": uuidSchema, "scriptRevision": map[string]any{"type": "integer", "minimum": 1},
		"state":    map[string]any{"type": "string", "enum": stepStates, "description": "Only passed lets the package go or completes the assignment: the Mac reported exit code 0. no-result means the Mac collected the script and sent no result in time. not-issued means the Mac never collected it, so it did not run, and BrewMDM asks again."},
		"exitCode": map[string]any{"type": []string{"integer", "null"}}, "queuedAt": timestamp, "endedAt": nullableTime,
		"retryable": map[string]any{"type": "boolean", "description": "The script used up its attempts. A retry allows more."},
	})
	nullableText := map[string]any{"type": []string{"string", "null"}}
	schemas["MDMPackageCatalogueMacRequests"] = closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("MDMPackageCatalogueMacRequest")}})
	schemas["MDMPackageCatalogueMacRequest"] = closedOpenAPIObject(
		[]string{"id", "kind", "enrolmentId", "revisionId", "targetVersion", "selfService", "state", "requestedAt", "endedAt", "scripts"}, map[string]any{
			"id":            map[string]any{"type": "string", "format": "uuid", "description": "Also the id of the install's delivery once the package was sent."},
			"kind":          map[string]any{"type": "string", "enum": []string{pkgcatalogue.MacInstall, pkgcatalogue.MacUninstall}},
			"enrolmentId":   uuidSchema,
			"deviceName":    nullableText,
			"logicalName":   nullableText,
			"modelName":     nullableText,
			"serialNumber":  nullableText,
			"revisionId":    uuidSchema,
			"targetVersion": text,
			"selfService":   map[string]any{"type": "boolean"},
			"state": map[string]any{"type": "string", "enum": []string{pkgcatalogue.MacRequestWaiting, pkgcatalogue.MacRequestWaitingForScript, pkgcatalogue.MacRequestPackageSent, pkgcatalogue.MacRequestDone,
				pkgcatalogue.MacRequestScriptFailed, pkgcatalogue.MacRequestNotInstalled, pkgcatalogue.MacRequestStillThere, pkgcatalogue.MacRequestChanged, pkgcatalogue.MacRequestExpired, pkgcatalogue.MacRequestCredentialEnded, pkgcatalogue.MacRequestScopeEnded, pkgcatalogue.MacRequestOfferEnded},
				"description": "An install is done when inventory shows the version and each script ended with exit code 0. An uninstall is done when its script ended with exit code 0 and later inventory does not list the app; still-installed means that inventory still lists it. changed means the item, its approval, the offer or the Mac changed first. expired means the Mac did not answer in time. credential-ended means that the requester or agent credential ended or lost its authority before anything more was sent. scope-ended means the Mac left the requester's permitted device scope before release. offer-ended means the offer or assignment authorising a scoped install ended before release."},
			"requestedAt": timestamp, "endedAt": nullableTime, "scripts": map[string]any{"type": "array", "items": ref("MDMPackageCatalogueScriptStep")},
		})
	stream := closedOpenAPIObject([]string{"text", "truncated"}, map[string]any{"text": map[string]any{"type": "string"}, "truncated": map[string]any{"type": "boolean"}})
	nullableNumber := map[string]any{"type": []string{"integer", "null"}}
	schemas["MDMPackageCatalogueScriptOutput"] = closedOpenAPIObject([]string{"stepId", "outcome", "exitCode", "signal", "startedAt", "finishedAt", "stdout", "stderr"}, map[string]any{
		"stepId":   uuidSchema,
		"outcome":  map[string]any{"type": "string", "enum": []string{"exited", pkgcatalogue.StepSignalled, pkgcatalogue.StepTimedOut, pkgcatalogue.StepInterrupted, pkgcatalogue.StepInterpreterUnavailable, pkgcatalogue.StepStartFailed}},
		"exitCode": nullableNumber, "signal": nullableNumber, "startedAt": nullableTime, "finishedAt": nullableTime, "stdout": stream, "stderr": stream,
	})

	schemas["MDMPackageCatalogueAssignment"] = closedOpenAPIObject([]string{"id", "itemId", "targetKind", "targetId", "versionPolicy", "revisionId", "mode", "releaseDelayDays", "deadlineDays", "createdAt", "createdByUserId", "withdrawnAt", "withdrawnByUserId"}, map[string]any{
		"id": uuidSchema, "itemId": uuidSchema, "targetKind": targetKind, "targetId": uuidSchema, "versionPolicy": policy, "revisionId": nullableUUID,
		"createdAt": timestamp, "createdByUserId": uuidSchema, "withdrawnAt": nullableTime, "withdrawnByUserId": nullableUUID,
		"prerequisiteItemId": uuidSchema, "minimumOsVersion": osVersion,
		"mode": mode, "releaseDelayDays": delay, "deadlineDays": deadline, "ownership": codeOwnershipMetadataSchema(),
	})
	schemas["MDMPackageCatalogueAssignments"] = closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("MDMPackageCatalogueAssignment")}, "truncated": map[string]any{"type": "boolean"},
	})
	schemas["MDMPackageCataloguePrerequisiteWait"] = map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"reason", "itemId"}, map[string]any{
			"reason": map[string]any{"const": pkgcatalogue.PrerequisiteAppInventoryUnavailable}, "itemId": uuidSchema, "observedAt": timestamp,
		}),
		closedOpenAPIObject([]string{"reason", "itemId", "observedAt"}, map[string]any{
			"reason": map[string]any{"const": pkgcatalogue.PrerequisiteAppNotInstalled}, "itemId": uuidSchema, "observedAt": timestamp,
		}),
		closedOpenAPIObject([]string{"reason", "itemId", "observedAt"}, map[string]any{
			"reason": map[string]any{"const": pkgcatalogue.PrerequisiteAppScriptUnfinished, "description": "The app is installed and its post-install script has not passed."}, "itemId": uuidSchema, "observedAt": timestamp,
		}),
		closedOpenAPIObject([]string{"reason", "minimumOsVersion"}, map[string]any{
			"reason": map[string]any{"const": pkgcatalogue.PrerequisiteOSInventoryUnavailable}, "minimumOsVersion": osVersion,
		}),
		closedOpenAPIObject([]string{"reason", "minimumOsVersion", "observedOsVersion", "observedAt"}, map[string]any{
			"reason": map[string]any{"const": pkgcatalogue.PrerequisiteOSBelowMinimum}, "minimumOsVersion": osVersion,
			"observedOsVersion": osVersion, "observedAt": timestamp,
		}),
	}}
	appInventory := closedOpenAPIObject([]string{"state", "version", "observedAt"}, map[string]any{
		"state":      map[string]any{"type": "string", "enum": []string{"reported", "absent", "unknown"}},
		"version":    map[string]any{"type": []string{"string", "null"}, "maxLength": catalogueLimits.ObservedVersionBytes},
		"observedAt": nullableTime,
	})
	appInventory["description"] = "Independent InstalledApplicationList evidence. In appReporting, missing and stale inventory is unknown."
	schemas["MDMAppReportingEvidence"] = closedOpenAPIObject([]string{"result", "installedInventory"}, map[string]any{
		"result":    map[string]any{"type": "string", "enum": []string{"observed", "unknown"}},
		"kind":      map[string]any{"type": "string", "enum": []string{pkgcatalogue.ReportPendingApp, pkgcatalogue.ReportPatcher}},
		"fact":      map[string]any{"type": "string", "enum": []string{"running", "not-running", "detected", "staged", "deferred", "attempted", "failed"}},
		"sampledAt": timestamp, "observedAt": timestamp, "installedInventory": appInventory,
	})
	schemas["MDMPackageCatalogueTargetStatus"] = closedOpenAPIObject([]string{"enrolmentId", "assignmentIds", "desired", "state", "verifiedBy", "ineligibleReason", "observation", "latestAttempt", "desiredAttempts", "retryable"}, map[string]any{
		"enrolmentId":   uuidSchema,
		"assignmentIds": map[string]any{"type": "array", "items": uuidSchema},
		"desired": map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"revisionId", "revisionNumber", "targetVersion"}, map[string]any{
			"revisionId": uuidSchema, "revisionNumber": map[string]any{"type": "integer", "minimum": 1}, "targetVersion": text,
		}), map[string]any{"type": "null"}}, "description": "The one revision the enrolment's assignments resolve to; null on conflict or while follow-approved has no active revision."},
		"state":            map[string]any{"type": "string", "enum": states, "description": "acknowledged means the Mac accepted the install command; it never means installed. Only verified means the desired version was observed, and verifiedBy says whether by the delivery's own correlated inventory answer or by fresh inventory."},
		"verifiedBy":       map[string]any{"type": []string{"string", "null"}, "enum": []any{"delivery", "inventory", nil}},
		"ineligibleReason": map[string]any{"type": []string{"string", "null"}, "enum": append(anySlice(reasons), nil)},
		"prerequisite":     ref("MDMPackageCataloguePrerequisiteWait"),
		"appReporting":     ref("MDMAppReportingEvidence"),
		"scripts":          map[string]any{"type": "array", "minItems": 1, "maxItems": 2, "items": ref("MDMPackageCatalogueScriptStep"), "description": "The latest run of each script around the package on this Mac. Absent when none was asked for."},
		"releaseReadyAt":   timestamp, "deadlineAt": timestamp, "overdue": map[string]any{"type": "boolean"},
		"observation": closedOpenAPIObject([]string{"state", "version", "observedAt"}, map[string]any{
			"state":      map[string]any{"type": "string", "enum": []string{"reported", "absent", "unknown"}},
			"version":    map[string]any{"type": []string{"string", "null"}, "maxLength": 255, "description": "The item's selected version field as the latest settled InstalledApplicationList answer reported it."},
			"observedAt": nullableTime,
		}),
		"latestAttempt": map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"number", "reason", "revisionId", "queuedAt", "outcome", "failureReason", "delivery"}, map[string]any{
			"number":     map[string]any{"type": "integer", "minimum": 1, "description": "Delivery sequence number. It keeps increasing across budget resets."},
			"reason":     map[string]any{"type": "string", "enum": []string{"install", "update", "retry"}},
			"revisionId": uuidSchema, "queuedAt": timestamp,
			"dispatchedAt": timestamp, "dispatchReason": map[string]any{"type": "string", "enum": []string{pkgcatalogue.DispatchDeadlineReached, pkgcatalogue.DispatchAppClosed}},
			"outcome":       map[string]any{"type": "string", "enum": []string{"in-progress", "verified", "not-verified", "refused", "lost"}},
			"failureReason": map[string]any{"type": []string{"string", "null"}, "description": "Safe reason for a failed attempt, with the device's numeric error code if available. Never includes device-supplied text."},
			"delivery":      ref("MDMApplicationDelivery"),
		}), map[string]any{"type": "null"}}},
		"desiredAttempts": map[string]any{"type": "integer", "minimum": 0, "maximum": catalogueLimits.AssignmentAttempts},
		"retryable":       map[string]any{"type": "boolean", "description": "The latest attempt is for the wanted revision and its spent budget can be reset. Delivery still needs fresh inventory."},
	})
	statusProperties := map[string]any{
		"itemId":    uuidSchema,
		"delivery":  map[string]any{"type": "string", "enum": []string{"available", "unavailable"}, "description": "unavailable until the deployment has a qualified device-facing catalogue package origin; reconciliation is refused then."},
		"targets":   map[string]any{"type": "array", "maxItems": catalogueLimits.ReconcileEnrolments, "items": ref("MDMPackageCatalogueTargetStatus")},
		"nextAfter": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "Pass as after for the next page of enrolments."},
	}
	schemas["MDMPackageCatalogueAssignmentStatus"] = closedOpenAPIObject([]string{"itemId", "delivery", "targets", "nextAfter"}, statusProperties)
	schemas["MDMPackageCatalogueReconcileFailure"] = closedOpenAPIObject([]string{"enrolmentId", "code"}, map[string]any{
		"enrolmentId": uuidSchema, "code": map[string]any{"type": "string", "enum": []string{pkgcatalogue.ReconcileFailureCode}},
	})
	reconcileProperties := map[string]any{"queued": map[string]any{"type": "integer", "minimum": 0}, "inventoryRequested": map[string]any{"type": "integer", "minimum": 0},
		"failures": map[string]any{"type": "array", "maxItems": catalogueLimits.ReconcileEnrolments, "items": ref("MDMPackageCatalogueReconcileFailure"), "description": "Enrolments whose own reconciliation failed. The page carries on past them; queued and inventoryRequested still count everything else."}}
	for key, value := range statusProperties {
		reconcileProperties[key] = value
	}
	schemas["MDMPackageCatalogueReconcileResult"] = closedOpenAPIObject([]string{"itemId", "delivery", "targets", "nextAfter", "queued", "inventoryRequested", "failures"}, reconcileProperties)

	assign := operation("Assign a catalogue item",
		freshNote+fmt.Sprintf(" Assigns the item to one enrolment or one device group, fixed to an approved revision or following approved releases. Optionally names a catalogue app that must already be installed and/or a minimum macOS version. All prerequisites on overlapping assignments must pass. This does not assign the prerequisite app. Cycles among live assignments return 409 prerequisite-cycle. The same live assignment for the target returns it with 200; a different live intent for the same target is 409 (withdraw it first), and so is an unapproved revision. An item already holding %d live assignments is 409 with error assignment-limit. An item whose delivery route is not command is 409 with error delivery-route. A new update-only, release-delay or deadline policy for a non-feed title with a documented vendor updater is 409 unsupported-update-owner with reason vendor-self-update; existing assignments remain in effect. Nothing is queued: reconciliation does that. Appends mdm.package-catalogue.assignment-set.", catalogueLimits.LiveAssignmentsPerItem),
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"201": jsonResponse("Assigned", "MDMPackageCatalogueAssignment"), "200": jsonResponse("The same assignment already exists", "MDMPackageCatalogueAssignment")}, writeErrors)
	assign["requestBody"] = jsonBody(closedOpenAPIObject([]string{"targetKind", "targetId", "versionPolicy"}, map[string]any{
		"targetKind": targetKind, "targetId": uuidSchema, "versionPolicy": policy, "revisionId": map[string]any{"type": "string", "format": "uuid", "description": "Required for fixed, refused for follow-approved."},
		"prerequisiteItemId": uuidSchema, "minimumOsVersion": osVersion,
		"mode": mode, "releaseDelayDays": delay, "deadlineDays": deadline,
	}))
	conflictResponse := assign["responses"].(map[string]any)["409"].(map[string]any)
	conflictResponse["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
		ownerErrorBodyOpenAPI("invalid-state"),
		closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": []string{"assignment-limit", "prerequisite-cycle", pkgcatalogue.IneligibleUpdateOwner, "delivery-route"}}}),
		closedOpenAPIObject([]string{"error", "reason"}, map[string]any{"error": map[string]any{"const": pkgcatalogue.IneligibleUpdateOwner}, "reason": map[string]any{"const": pkgcatalogue.VendorSelfUpdateReason}}),
	}}}}
	addCodeOwnedConflict(assign)
	paths[mdmPackageCatalogueAssignmentsPath] = map[string]any{
		"get": operation("Read a catalogue item's assignments",
			fmt.Sprintf("Requires a browser session holding fleet.read. Live assignments first, newest first, at most %d.", limits.PageItems),
			"fleet.read", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Assignments", "MDMPackageCatalogueAssignments")}, readErrors),
		"post": assign,
	}
	withdraw := operation("Withdraw a catalogue assignment",
		freshNote+" Records the one withdrawal; withdrawing a withdrawn assignment returns it unchanged. Later reconciliation ignores it. It neither uninstalls nor recalls a delivery already queued. Appends mdm.package-catalogue.assignment-withdrawn.",
		"operations.create", []map[string]any{pathID("itemId"), pathID("assignmentId")}, map[string]any{"200": jsonResponse("Withdrawn", "MDMPackageCatalogueAssignment")}, writeErrors)
	withdraw["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{}))
	addCodeOwnedConflict(withdraw)
	paths[mdmPackageCatalogueWithdrawalPath] = map[string]any{"post": withdraw}

	paths[mdmPackageCatalogueStatusPath] = map[string]any{"get": operation("Read assignment status",
		fmt.Sprintf("Requires a browser session holding fleet.read. For each assigned enrolment, at most %d per page by enrolment ID: the desired revision, the latest delivery attempt with its queued, acknowledged and verified facts, the latest settled installed-application observation, and one state. waiting-for-prerequisite includes the first unmet condition and its available source time. Acknowledgement alone never makes a state verified. Queues nothing.", catalogueLimits.ReconcileEnrolments),
		"fleet.read", []map[string]any{pathID("itemId"), {"name": "after", "in": "query", "required": false, "schema": uuidSchema}},
		map[string]any{"200": jsonResponse("Status", "MDMPackageCatalogueAssignmentStatus")}, readErrors)}

	reconcile := operation("Reconcile a catalogue item's assignments",
		freshNote+fmt.Sprintf(" Evaluates one page of assigned enrolments (at most %d) and, where fresh inventory proves the app missing or at an older comparable version and all assignment prerequisites are met, queues exactly one delivery of the desired revision through the enterprise application delivery contract, each with its mdm.application.delivery-requested audit fact. Never queues beside an attempt in progress, never downgrades, and retries only after an attempt ended and a newer observation supports it, at most %d attempts for the revision in its current budget period. Asks a Mac for inventory when no fresh answer decides. 503 while delivery is unavailable.", catalogueLimits.ReconcileEnrolments, catalogueLimits.AssignmentAttempts),
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Reconciled", "MDMPackageCatalogueReconcileResult")}, writeErrors)
	reconcile["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{"after": uuidSchema}))
	paths[mdmPackageCatalogueReconcilePath] = map[string]any{"post": reconcile}

	schemas["MDMPackageCatalogueRetryResult"] = closedOpenAPIObject([]string{"reset"}, map[string]any{
		"reset": map[string]any{"type": "integer", "minimum": 0, "maximum": catalogueLimits.ReconcileEnrolments},
	})
	retry := operation("Reset spent catalogue delivery budgets",
		freshNote+" Resets only a named delivery that is still the latest attempt at the wanted revision, still exhausted and still assigned. Without assignmentId exactly one delivery is allowed. With assignmentId, only current members of that assignment are considered. Targets that no longer qualify are unchanged. Each reset appends mdm.package-catalogue.delivery-retried. No command is queued here; normal reconciliation applies. Targets commit separately; retry the same IDs safely if a request is interrupted.",
		"operations.create", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Budgets reset", "MDMPackageCatalogueRetryResult")}, writeErrors)
	retry["requestBody"] = jsonBody(closedOpenAPIObject([]string{"deliveryIds"}, map[string]any{
		"assignmentId": uuidSchema, "deliveryIds": map[string]any{"type": "array", "minItems": 1, "maxItems": catalogueLimits.ReconcileEnrolments, "items": uuidSchema},
	}))
	paths[mdmPackageCatalogueRetryPath] = map[string]any{"post": retry}

	schemas["MDMPackageCatalogueScriptRetryResult"] = closedOpenAPIObject([]string{"reset"}, map[string]any{"reset": map[string]any{"type": "boolean"}})
	retryStep := operation("Allow a failed package script more attempts",
		freshNote+" Names the exact failed step. It is reset only while it is still the latest failure, its attempts are spent and the Mac is still assigned; otherwise reset is false. A reset appends mdm.package-catalogue.delivery-retried with scriptStepId. Only the script runs again. A package that is already installed is not sent.",
		"operations.create", []map[string]any{pathID("itemId"), pathID("stepId")}, map[string]any{"200": jsonResponse("Attempts reset", "MDMPackageCatalogueScriptRetryResult")}, writeErrors)
	retryStep["requestBody"] = jsonBody(closedOpenAPIObject([]string{}, map[string]any{}))
	paths[mdmPackageCatalogueStepRetryPath] = map[string]any{"post": retryStep}
	paths[mdmPackageCatalogueMacRequestsPath] = map[string]any{"get": operation("Read the installs and uninstalls that people asked for on one Mac",
		"Requires fleet.read. Lists the item's latest uninstalls and the one-off and self-service installs that run scripts, newest first. An install without scripts is only in the enrolment's application deliveries.",
		"fleet.read", []map[string]any{pathID("itemId")}, map[string]any{"200": jsonResponse("Asks", "MDMPackageCatalogueMacRequests")}, readErrors)}
}

func anySlice(values []string) []any {
	out := make([]any, 0, len(values))
	for _, value := range values {
		out = append(out, value)
	}
	return out
}

func cataloguePresentationProperties() map[string]any {
	presentationLimits := adminapi.CataloguePresentationLimitsV1()
	return map[string]any{
		"description": map[string]any{"type": "string", "maxLength": presentationLimits.DescriptionUTF8Bytes, "description": "Plain text, bounded in UTF-8 bytes."},
		"category":    map[string]any{"type": "string", "maxLength": presentationLimits.CategoryUTF8Bytes, "description": "An operator-named category, bounded in UTF-8 bytes."},
		"iconPNG":     map[string]any{"type": "string", "maxLength": base64.StdEncoding.EncodedLen(presentationLimits.IconPNGBytes), "contentEncoding": "base64", "contentMediaType": "image/png", "description": "A bounded PNG. The server stores only a fresh image encoded from its pixels."},
	}
}
