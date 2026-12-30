package httpapi

import protocol "github.com/m7kni/brewmdm-protocol/go/versionlock"

// addVersionLockOpenAPI is intentionally a contribution rather than a router
// edit. The integration pass calls it only when the corresponding owner route
// configuration is mounted.
func addVersionLockOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	stringArray := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	platform := closedOpenAPIObject([]string{"os", "architecture"}, map[string]any{"os": map[string]any{"const": "macos"}, "architecture": map[string]any{"enum": []string{"arm64", "x86_64"}}})
	bottle := closedOpenAPIObject([]string{"os", "architecture", "tag", "sha256"}, map[string]any{"os": map[string]any{"const": "macos"}, "architecture": map[string]any{"enum": []string{"arm64", "x86_64"}}, "tag": map[string]any{"type": "string", "minLength": 1}, "sha256": digest})
	formula := closedOpenAPIObject([]string{"identity", "version", "revision", "dependencies", "bottles"}, map[string]any{"identity": map[string]any{"type": "string", "minLength": 1}, "version": map[string]any{"type": "string", "minLength": 1}, "revision": map[string]any{"type": "integer", "minimum": 0}, "dependencies": stringArray, "bottles": map[string]any{"type": "array", "minItems": 1, "items": bottle}})
	manifest := closedOpenAPIObject([]string{"schemaId", "schemaVersion", "manifestId", "createdAt", "generatorVersion", "brewfileSourceDigest", "snapshot", "platforms", "formulae"}, map[string]any{
		"schemaId": map[string]any{"const": protocol.ManifestSchemaIDV1}, "schemaVersion": map[string]any{"const": 1}, "manifestId": map[string]any{"type": "string", "format": "uuid"}, "createdAt": map[string]any{"type": "string", "format": "date-time"}, "generatorVersion": map[string]any{"type": "string", "minLength": 1}, "brewfileSourceDigest": digest,
		"snapshot": closedOpenAPIObject([]string{"id", "tapCommit"}, map[string]any{"id": map[string]any{"type": "string", "minLength": 1}, "tapCommit": map[string]any{"type": "string", "minLength": 1}}), "platforms": map[string]any{"type": "array", "minItems": 1, "items": platform}, "formulae": map[string]any{"type": "array", "minItems": 1, "items": formula},
	})
	assignment := closedOpenAPIObject([]string{"schemaId", "schemaVersion", "semantic", "requiredConsumerCapability", "effectiveRevision", "manifestDigest", "snapshotId", "issuedAt"}, map[string]any{"schemaId": map[string]any{"const": protocol.AssignmentSchemaIDV1}, "schemaVersion": map[string]any{"const": 1}, "semantic": map[string]any{"const": "advisory-desired-state"}, "requiredConsumerCapability": map[string]any{"const": "version-locking-visibility/v1"}, "effectiveRevision": map[string]any{"type": "integer", "minimum": 1}, "manifestDigest": digest, "snapshotId": map[string]any{"type": "string", "minLength": 1}, "issuedAt": map[string]any{"type": "string", "format": "date-time"}})
	drift := closedOpenAPIObject([]string{"endpointId", "manifestDigest", "effectiveRevision", "groupId", "identity", "status", "observationId", "collectedAt", "observedAt"}, map[string]any{
		"endpointId": map[string]any{"type": "string", "format": "uuid"},
		"manifestDigest": map[string]any{"type": "string", "pattern": digest["pattern"],
			"description": "Immutable manifest compared in this drift snapshot, not the separately fetched current assignment."},
		"effectiveRevision": map[string]any{"type": []string{"integer", "null"}, "minimum": 1,
			"description": "Effective assignment revision selected in the drift snapshot, or null when a group lock selected the manifest. Not a receipt or evidence of assignment application."},
		"groupId": map[string]any{"type": []string{"string", "null"}, "format": "uuid",
			"description": "Device group whose lock selected the manifest through the endpoint's current group membership, or null when the signed assignment at the endpoint's policy head did. Exactly one of effectiveRevision and groupId is set. A group lock is not yet delivered to the endpoint."},
		"identity": map[string]any{"type": "string", "minLength": 1},
		"status":   map[string]any{"enum": []string{"exact", "missing", "different", "unexpected", "unproven"}},
		"observationId": map[string]any{"type": []string{"string", "null"}, "format": "uuid",
			"description": "Current inventory head for the endpoint, or null if none. Not a receipt or evidence of assignment application."},
		"collectedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time",
			"description": "When the current inventory observation was collected, or null if none."},
		"observedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "Alias for collectedAt."},
	})
	schemas["VersionLockManifestV1"] = manifest
	schemas["VersionLockAssignmentV1"] = assignment
	schemas["VersionLockDriftV1"] = drift
	groupLock := closedOpenAPIObject([]string{"groupId", "groupName", "revision", "manifestDigest", "snapshotId", "sourceStale", "changedAt", "memberCount", "conflictCount"}, map[string]any{
		"groupId":   map[string]any{"type": "string", "format": "uuid"},
		"groupName": map[string]any{"type": "string", "minLength": 1},
		"revision":  map[string]any{"type": "integer", "minimum": 1, "description": "Group lock revision; send it back as expectedRevision to change the lock."},
		"manifestDigest": map[string]any{"type": []string{"string", "null"}, "pattern": digest["pattern"],
			"description": "Manifest the group locks to, or null after a withdrawal."},
		"snapshotId":    map[string]any{"type": []string{"string", "null"}},
		"sourceStale":   map[string]any{"type": "boolean", "description": "The manifest's Brewfile has changed since generation. The lock stays in place; drift still compares against it."},
		"changedAt":     map[string]any{"type": "string", "format": "date-time"},
		"memberCount":   map[string]any{"type": "integer", "minimum": 0, "description": "Active endpoints in the group's current committed membership."},
		"conflictCount": map[string]any{"type": "integer", "minimum": 0, "description": "Members whose groups lock to more than one manifest, which have no group lock."},
	})
	schemas["VersionLockGroupLockV1"] = groupLock
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	parameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
	paths["/api/v1/version-locks"] = map[string]any{"get": map[string]any{"summary": "List immutable advisory version-lock manifests", "security": security, "parameters": parameters, "responses": map[string]any{"200": map[string]any{"description": "Manifests"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}}}}
	paths["/api/v1/version-locks/assignments"] = map[string]any{"get": map[string]any{"summary": "Read signed advisory assignments separately from observed inventory drift", "security": security, "parameters": parameters, "responses": map[string]any{"200": map[string]any{"description": "Assignments"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}}}}
	paths["/api/v1/version-locks/group-locks"] = map[string]any{"get": map[string]any{"summary": "Read each device group's current advisory version lock", "security": security, "parameters": parameters, "responses": map[string]any{"200": map[string]any{"description": "Group locks", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": groupLock}})}}}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}}}}
	paths["/api/v1/version-locks/drift"] = map[string]any{"get": map[string]any{"summary": "Read conservative inventory-derived version-lock drift", "security": security, "parameters": parameters, "responses": map[string]any{"200": map[string]any{"description": "Drift", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": drift}})}}}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}}}}
	addBrowserSessionPaths(document, paths)
}

func addVersionLockGroupLockOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	digest := map[string]any{"type": []string{"string", "null"}, "pattern": "^[0-9a-f]{64}$"}
	paths[versionLockGroupLockPath] = map[string]any{"put": map[string]any{
		"summary":     "Lock a device group to an advisory version-lock manifest, or withdraw its lock",
		"description": "The lock follows the group's current committed membership and changes no signed effective policy. Asking for the lock the group already has, or withdrawing a lock it does not have, succeeds with changed false whatever expectedRevision says. Any other change must name the group's current lock revision (0 for a group never locked).",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
			{"name": "groupId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"manifestDigest", "expectedRevision"}, map[string]any{
			"manifestDigest":   digest,
			"expectedRevision": map[string]any{"type": "integer", "minimum": 0},
		})}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "The group's lock after the request", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"groupId", "revision", "manifestDigest", "changed"}, map[string]any{
				"groupId":        map[string]any{"type": "string", "format": "uuid"},
				"revision":       map[string]any{"type": "integer", "minimum": 0},
				"manifestDigest": digest,
				"changed":        map[string]any{"type": "boolean"},
			})}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Policy activation authority required"},
			"404": map[string]any{"description": "Group or manifest not found"},
			"409": map[string]any{"description": "group-lock-changed: the lock changed after it was read; stale-source: the manifest's Brewfile has changed since generation"},
			"503": map[string]any{"description": "Service unavailable"},
		},
	}}
	addBrowserSessionPaths(document, paths)
}

func addVersionLockCompareOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	get := paths["/api/v1/version-locks"].(map[string]any)["get"].(map[string]any)
	parameters := get["parameters"].([]map[string]any)
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	get["summary"] = "List or compare immutable advisory version-lock manifests"
	get["description"] = "Omit both query parameters to list manifests. To compare, send exactly one from and one to digest . The named sides define order and imply no upgrade direction."
	get["parameters"] = append(append([]map[string]any(nil), parameters...),
		map[string]any{"name": "from", "in": "query", "required": false, "schema": digest},
		map[string]any{"name": "to", "in": "query", "required": false, "schema": digest})
	comparisonValue := map[string]any{"oneOf": []map[string]any{{"type": "null"}, closedOpenAPIObject([]string{"version", "revision"}, map[string]any{
		"version": map[string]any{"type": "string", "minLength": 1}, "revision": map[string]any{"type": "string", "pattern": "^(0|[1-9][0-9]*)$", "description": "Exact unsigned revision in decimal, encoded as text."},
	})}}
	row := closedOpenAPIObject([]string{"identity", "kind", "from", "to"}, map[string]any{
		"identity": map[string]any{"type": "string", "minLength": 1},
		"kind":     map[string]any{"enum": []string{"added", "removed", "changed"}},
		"from":     comparisonValue,
		"to":       comparisonValue,
	})
	listed := closedOpenAPIObject([]string{"manifestId", "manifestDigest", "snapshotId", "createdAt"}, map[string]any{
		"manifestId": map[string]any{"type": "string", "format": "uuid"}, "manifestDigest": digest,
		"snapshotId": map[string]any{"type": "string"}, "createdAt": map[string]any{"type": "string", "format": "date-time"},
	})
	items := map[string]any{"anyOf": []map[string]any{{"type": "array", "items": listed}, {"type": "array", "items": row}}}
	responses := get["responses"].(map[string]any)
	responses["200"] = map[string]any{"description": "Manifests, or formula version/revision differences for the two requested manifests", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"items"}, map[string]any{"items": items})}}}
	responses["400"] = map[string]any{"description": "Invalid request or comparison selectors"}
	responses["503"] = map[string]any{"description": "No complete comparison is available"}
}

func addVersionLockReceiptOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	receipt := closedOpenAPIObject([]string{"schemaId", "protocolVersion", "instanceId", "deviceId", "deviceKeyId", "deviceKeyFingerprint", "deviceAuthorityVersion", "receiptId", "effectiveRevision", "manifestDigest", "outcome", "occurredAt", "signature"}, map[string]any{
		"schemaId": map[string]any{"const": "urn:brewmdm:protocol:version-lock-application-receipt:v1"}, "protocolVersion": map[string]any{"const": 1},
		"instanceId": map[string]any{"type": "string", "format": "uuid"}, "deviceId": map[string]any{"type": "string", "format": "uuid"}, "deviceKeyId": map[string]any{"type": "string", "format": "uuid"},
		"deviceKeyFingerprint": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}, "deviceAuthorityVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740991},
		"receiptId": map[string]any{"type": "string", "format": "uuid"}, "effectiveRevision": map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740991}, "manifestDigest": digest,
		"outcome": map[string]any{"enum": []string{"applied", "refused", "failed"}}, "reason": map[string]any{"type": "string", "minLength": 1, "maxLength": 4096, "pattern": "^[\\x20-\\x7e]+$"}, "occurredAt": map[string]any{"type": "string", "format": "date-time"},
		"signature": closedOpenAPIObject([]string{"purpose", "domain", "algorithm", "value"}, map[string]any{
			"purpose": map[string]any{"const": "version-lock-application-receipt-v1"}, "domain": map[string]any{"const": "brewmdm version-lock-application-receipt v1"},
			"algorithm": map[string]any{"const": "p256-sha256-p1363"}, "value": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{85}[AQgw]$"},
		}),
	})
	schemas["VersionLockApplicationReceiptV1"] = receipt
	paths["/agent/v1/version-lock/application-receipts"] = map[string]any{"post": map[string]any{
		"summary": "Record a device-key-signed version-lock application receipt", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": receipt}}},
		"responses":   map[string]any{"200": map[string]any{"description": "Committed or replayed"}, "400": map[string]any{"description": "Invalid receipt"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Assignment or replay conflict"}, "503": map[string]any{"description": "Service unavailable"}},
	}}
}
