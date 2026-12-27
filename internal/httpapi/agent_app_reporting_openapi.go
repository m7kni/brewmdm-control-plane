package httpapi

import (
	"maps"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func addAgentAppReportingOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	security := []map[string]any{{"DeviceSessionBearer": []string{}}}
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		panic(err)
	}
	id := map[string]any{"type": "string", "format": "uuid"}
	seconds := map[string]any{"type": "integer", "minimum": 0, "maximum": deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds}
	version := map[string]any{"const": appobservation.AppObservationReceiptsV1FormatVersion}
	bundle := map[string]any{"type": "string", "pattern": `^[A-Za-z0-9][A-Za-z0-9.-]*$`, "maxLength": appobservation.AppObservationReceiptsV1BundleIdentifierUtf8Bytes}
	release := map[string]any{"type": "string", "pattern": `^[A-Za-z0-9][A-Za-z0-9.+-]*$`, "maxLength": appobservation.AppObservationReceiptsV1PatcherReleaseAsciiBytes}
	text := map[string]any{"type": "string"}
	scope := func(kind string) map[string]any {
		keys := []string{"scopeId", "itemId", "kind", "bundleIdentifier", "targetVersion", "issuedAt"}
		fields := map[string]any{"scopeId": id, "itemId": id, "kind": map[string]any{"const": kind}, "bundleIdentifier": bundle, "targetVersion": text, "issuedAt": seconds}
		if kind == pkgcatalogue.ReportPendingApp {
			fields["title"], fields["deadlineAt"] = text, seconds
		}
		if kind == pkgcatalogue.ReportPatcher {
			keys = append(keys, "expectedPatcherRelease", "patcherLabel")
			fields["expectedPatcherRelease"], fields["patcherLabel"] = release, text
		}
		return closedOpenAPIObject(keys, fields)
	}
	schemas["AgentAppReportingScopeV1"] = closedOpenAPIObject([]string{"protocolVersion", "scopes", "nextAfter"}, map[string]any{
		"protocolVersion": version,
		"scopes":          map[string]any{"type": "array", "maxItems": limits.ReconcileEnrolments, "items": map[string]any{"oneOf": []any{scope(pkgcatalogue.ReportPendingApp), scope(pkgcatalogue.ReportPatcher)}}},
		"nextAfter":       map[string]any{"oneOf": []any{id, map[string]any{"type": "null"}}},
	})
	paths[agentAppReportingScopePath] = map[string]any{"get": map[string]any{
		"description": "Read this Mac's current reporting scopes. Send no body. Follow nextAfter until null, even if a page has no grants. A scope is not execution authority.", "security": security,
		"parameters": []map[string]any{{"name": "after", "in": "query", "schema": id}},
		"responses": map[string]any{"200": map[string]any{"description": "Current scopes", "headers": noStoreOpenAPIHeader(),
			"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AgentAppReportingScopeV1"}}}}, "400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	receipt := func(path, schemaID, fact string, facts []string, patcher bool) {
		keys := []string{"schemaId", "protocolVersion", "scopeId", "bundleIdentifier", "sampledAt", "evidence"}
		fields := map[string]any{
			"schemaId": map[string]any{"const": schemaID}, "protocolVersion": version, "scopeId": id, "bundleIdentifier": bundle, "sampledAt": seconds,
			"evidence": map[string]any{"oneOf": []any{
				closedOpenAPIObject([]string{"result"}, map[string]any{"result": map[string]any{"const": "unknown"}}),
				closedOpenAPIObject([]string{"result", "observedAt"}, map[string]any{"result": map[string]any{"const": "stale"}, "observedAt": seconds}),
				closedOpenAPIObject([]string{"result", "observedAt", fact}, map[string]any{"result": map[string]any{"const": "observed"}, "observedAt": seconds, fact: map[string]any{"type": "string", "enum": facts}}),
			}},
		}
		if patcher {
			keys = append(keys, "expectedPatcherRelease")
			fields["expectedPatcherRelease"] = release
		}
		body, note := closedOpenAPIObject(keys, fields), ""
		if patcher {
			later := maps.Clone(fields)
			later["schemaId"] = map[string]any{"const": appobservation.PatcherProgressReceiptSchemaIDV2}
			later["protocolVersion"] = map[string]any{"const": appobservation.PatcherProgressReceiptV2ProtocolVersion}
			later["installedSignature"] = map[string]any{"oneOf": []any{
				closedOpenAPIObject([]string{"result", "teamIdentifier"}, map[string]any{"result": map[string]any{"const": string(appobservation.InstalledSignatureResultV2Signed)},
					"teamIdentifier": map[string]any{"type": "string", "pattern": "^[A-Z0-9]+$", "minLength": appobservation.AppObservationReceiptsV1TeamIdentifierAsciiBytes, "maxLength": appobservation.AppObservationReceiptsV1TeamIdentifierAsciiBytes}}),
				closedOpenAPIObject([]string{"result"}, map[string]any{"result": map[string]any{"const": string(appobservation.InstalledSignatureResultV2Unsigned)}}),
				closedOpenAPIObject([]string{"result"}, map[string]any{"result": map[string]any{"const": string(appobservation.InstalledSignatureResultV2Unreadable)}}),
			}}
			body = map[string]any{"oneOf": []any{body, closedOpenAPIObject(append(slices.Clone(keys), "installedSignature"), later)}}
			note = " Version 2 adds the team that signed the installed app, as the Mac read it at sampledAt. The server compares it with the reviewed definition."
		}
		paths[path] = map[string]any{"post": map[string]any{
			"description": "Submit one bounded observation for the exact scope. A report never proves an installed version or causes an action. Older valid retries do not advance freshness." + note,
			"security":    security, "requestBody": map[string]any{"required": true, "content": map[string]any{
				"application/json": map[string]any{"schema": body},
			}},
			"responses": map[string]any{"204": map[string]any{"description": "Observation accepted or unchanged", "headers": noStoreOpenAPIHeader()},
				"400": map[string]any{"description": "Invalid receipt"}, "401": map[string]any{"description": "Unauthorized"},
				"409": map[string]any{"description": "Not a current reporting scope or source time"}, "503": map[string]any{"description": "Unavailable"}},
		}}
	}
	receipt(agentAppReportingPendingPath, appobservation.PendingAppReceiptSchemaIDV1, "runningState", []string{"running", "not-running"}, false)
	receipt(agentAppReportingPatcherPath, appobservation.PatcherProgressReceiptSchemaIDV1, "stage", []string{"detected", "staged", "deferred", "attempted", "failed"}, true)

	fileVersion := map[string]any{"const": definitionfiles.DefinitionFilesV1FormatVersion}
	path := map[string]any{"type": "string", "minLength": 1, "maxLength": definitionfiles.DefinitionFilesV1PathAsciiBytes}
	schemas["AgentDefinitionFileScopePageV1"] = closedOpenAPIObject([]string{"schemaId", "protocolVersion", "scopes", "nextAfter"}, map[string]any{
		"schemaId": map[string]any{"const": definitionfiles.DefinitionFileScopePageSchemaIDV1}, "protocolVersion": fileVersion,
		"scopes": map[string]any{"type": "array", "maxItems": definitionfiles.DefinitionFilesV1ScopesPerPage, "items": closedOpenAPIObject(
			[]string{"scopeId", "itemId", "attemptId", "kind", "root", "paths", "issuedAt"}, map[string]any{
				"scopeId": id, "itemId": id, "attemptId": id, "kind": map[string]any{"const": definitionfiles.DefinitionFilesScopeKindV1},
				"root":     map[string]any{"type": "string", "maxLength": definitionfiles.DefinitionFilesV1RootAsciiBytes},
				"paths":    map[string]any{"type": "array", "minItems": 1, "maxItems": definitionfiles.DefinitionFilesV1FilesPerScope, "items": path},
				"issuedAt": seconds,
			})},
		"nextAfter": map[string]any{"oneOf": []any{id, map[string]any{"type": "null"}}},
	})
	reader := map[string]any{"name": definitionReaderHeader, "in": "header", "schema": map[string]any{"type": "string", "const": sharedDefinitionReader},
		"description": "Send once on each page and receipt if this agent can read the shared App Auto-Patch definitions. A scope request without this declaration withdraws previous support. Only the original Audacity locations are available without it."}
	paths[agentDefinitionFilesScopePath] = map[string]any{"get": map[string]any{
		"description": "Read the reviewed definition file locations this Mac may read now. Send no body. Follow nextAfter until null, even if a page has no scopes. A scope names one sent package and ends with a later send, a new pairing or withdrawn consent. It is not execution authority.", "security": security,
		"parameters": []map[string]any{reader, {"name": "after", "in": "query", "schema": id}},
		"responses": map[string]any{"200": map[string]any{"description": "Current definition file scopes", "headers": noStoreOpenAPIHeader(),
			"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/AgentDefinitionFileScopePageV1"}}}}, "400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths[agentDefinitionFilesPath] = map[string]any{"post": map[string]any{
		"parameters":  []map[string]any{reader},
		"description": "Submit one reading of the exact locations in a scope: the path, size and SHA-256 digest of each regular file that is there, in path order. Leave out a file that is not there. The reading carries no owner, group or mode and never proves that a title is installed. An exact retry changes nothing.",
		"security":    security, "requestBody": map[string]any{"required": true, "content": map[string]any{
			"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"schemaId", "protocolVersion", "scopeId", "attemptId", "observedAt", "files"}, map[string]any{
				"schemaId": map[string]any{"const": definitionfiles.DefinitionFileReceiptSchemaIDV1}, "protocolVersion": fileVersion,
				"scopeId": id, "attemptId": id, "observedAt": seconds,
				"files": map[string]any{"type": "array", "maxItems": definitionfiles.DefinitionFilesV1FilesPerScope, "items": closedOpenAPIObject([]string{"path", "size", "sha256"}, map[string]any{
					"path": path, "size": map[string]any{"type": "integer", "minimum": 0, "maximum": definitionfiles.DefinitionFilesV1FileSizeBytes},
					"sha256": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
				})},
			})},
		}},
		"responses": map[string]any{"204": map[string]any{"description": "Reading accepted or unchanged", "headers": noStoreOpenAPIHeader()},
			"400": map[string]any{"description": "Invalid receipt"}, "401": map[string]any{"description": "Unauthorized"},
			"409": map[string]any{"description": "Not a current scope, or a file outside it"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
