package httpapi

import (
	"strconv"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/baseline"
)

// addOwnerBaselineOpenAPI documents the owner baseline routes: the reads and
// the write-only binding save. The
// export and diff bodies are the library's allowlisted documents, described by
// their format constants; no tenant value has a schema here. Page sizes follow
// the Owner API limits source.
func addOwnerBaselineOpenAPI(document map[string]any, limits adminapi.Limits) {
	if document == nil {
		return
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	ownerSecurity := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}

	revisionPattern := map[string]any{"type": "string", "pattern": `^[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}$`}
	schemas["MDMBaselineRevisionsV1"] = closedOpenAPIObject([]string{"format", "revisions"}, map[string]any{
		"format": map[string]any{"const": baseline.RevisionsFormat},
		"revisions": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"revision", "digest"}, map[string]any{
			"revision": revisionPattern,
			"digest":   map[string]any{"type": "string", "pattern": `^sha256:[0-9a-f]{64}$`},
		})},
	})
	schemas["MDMBaselineBindingsPageV1"] = closedOpenAPIObject([]string{"format", "revisions"}, map[string]any{
		"format": map[string]any{"const": baseline.BindingsFormat},
		"revisions": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": closedOpenAPIObject([]string{"revision", "values", "grants", "createdAt"}, map[string]any{
			"revision":  map[string]any{"type": "integer", "minimum": 1},
			"values":    map[string]any{"type": "integer", "minimum": 0, "maximum": baseline.MaxBindingValues},
			"grants":    map[string]any{"type": "integer", "minimum": 0, "maximum": baseline.MaxBindingGrants},
			"createdAt": map[string]any{"type": "string", "format": "date-time"},
		})},
		"nextCursor": map[string]any{"type": "integer", "minimum": 1},
	})

	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}
	fetch := []map[string]any{
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	download := func(description string, schema map[string]any, extra ...map[string]any) map[string]any {
		return map[string]any{
			"description": description,
			"security":    ownerSecurity,
			"parameters":  append(append([]map[string]any{csrf}, fetch...), extra...),
			"responses": map[string]any{
				"200": map[string]any{
					"description": description,
					"headers": map[string]any{
						"Cache-Control":          map[string]any{"schema": map[string]any{"const": "no-store"}},
						"X-Content-Type-Options": map[string]any{"schema": map[string]any{"const": "nosniff"}},
						"Content-Disposition":    map[string]any{"schema": map[string]any{"type": "string"}, "description": "Present on export and diff downloads only"},
					},
					"content": map[string]any{"application/json": map[string]any{"schema": schema}},
				},
				"400": endpointLogErrorResponse("Invalid request"),
				"401": endpointLogErrorResponse("Unauthorized"),
				"403": endpointLogErrorResponse("Forbidden"),
				"404": endpointLogErrorResponse("Revision not published"),
				"503": endpointLogErrorResponse("Unavailable"),
			},
		}
	}
	revisionParameter := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": revisionPattern}
	}
	paths["/api/v1/mdm/baseline/revisions"] = map[string]any{"get": download("List the published baseline revisions", endpointLogRef("MDMBaselineRevisionsV1"))}
	paths["/api/v1/mdm/baseline/revisions/{revision}/templates/{template}/export"] = map[string]any{"get": download(
		"Download the deterministic allowlisted export of one published revision and template",
		map[string]any{"type": "object", "description": "Document format " + baseline.ExportFormat},
		revisionParameter("revision"),
		map[string]any{"name": "template", "in": "path", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"laptop", "server"}}},
	)}
	paths["/api/v1/mdm/baseline/revisions/{from}/diff/{to}"] = map[string]any{"get": download(
		"Download the deterministic diff between two published revisions",
		map[string]any{"type": "object", "description": "Document format " + baseline.DiffFormat},
		revisionParameter("from"), revisionParameter("to"),
	)}
	identity := closedOpenAPIObject([]string{"identifier", "identifierType", "codeRequirement"}, map[string]any{
		"identifier": map[string]any{"type": "string"}, "identifierType": map[string]any{"type": "string"}, "codeRequirement": map[string]any{"type": "string"},
	})
	schemas["MDMBaselineBindingSaveV1"] = closedOpenAPIObject([]string{"values", "pppc"}, map[string]any{
		"values": map[string]any{"type": "array", "maxItems": baseline.MaxBindingValues, "items": closedOpenAPIObject([]string{"row", "placeholder", "value"}, map[string]any{
			"row":         map[string]any{"type": "string"},
			"placeholder": map[string]any{"type": "string", "enum": baseline.Placeholders},
			"value":       map[string]any{"type": "string", "minLength": 1, "writeOnly": true, "description": "Write-only tenant value; sealed at rest and never returned"},
		})},
		"pppc": map[string]any{"type": "array", "maxItems": baseline.MaxBindingGrants, "items": closedOpenAPIObject([]string{"row", "service", "authorization", "identity"}, map[string]any{
			"row": map[string]any{"type": "string"}, "service": map[string]any{"type": "string"}, "authorization": map[string]any{"type": "string"},
			"identity": identity, "receiver": identity,
		})},
	})
	schemas["MDMBaselineBindingSummaryV1"] = closedOpenAPIObject([]string{"revision", "values", "grants", "createdAt"}, map[string]any{
		"revision":  map[string]any{"type": "integer", "minimum": 1},
		"values":    map[string]any{"type": "integer", "minimum": 0, "maximum": baseline.MaxBindingValues},
		"grants":    map[string]any{"type": "integer", "minimum": 0, "maximum": baseline.MaxBindingGrants},
		"createdAt": map[string]any{"type": "string", "format": "date-time"},
	})
	save := map[string]any{
		"description": "Save a new immutable tenant binding revision (write-only). Needs a fresh native Owner or Admin session; the body is capped by mdmBaselineBindingRequestBytes and no response or error echoes a value. Idempotency-Key is rejected.",
		"security":    ownerSecurity,
		"parameters": append(append([]map[string]any{csrf}, fetch...),
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must be the console origin"},
		),
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{
			"schema": endpointLogRef("MDMBaselineBindingSaveV1"),
		}}, "description": "At most " + strconv.FormatUint(limits.MDMBaselineBindingRequestBytes, 10) + " bytes (mdmBaselineBindingRequestBytes)"},
		"responses": map[string]any{
			"200": map[string]any{
				"description": "The stored revision's value-free summary",
				"headers":     map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}},
				"content":     map[string]any{"application/json": map[string]any{"schema": endpointLogRef("MDMBaselineBindingSummaryV1")}},
			},
			"400": endpointLogErrorResponse("Invalid request or binding"),
			"401": endpointLogErrorResponse("Unauthorized"),
			"403": endpointLogErrorResponse("Forbidden: not a fresh native Owner or Admin session"),
			"503": endpointLogErrorResponse("Unavailable"),
		},
	}
	paths["/api/v1/mdm/baseline/bindings"] = map[string]any{"put": save, "get": download(
		"Page the value-free summaries of stored tenant binding revisions",
		endpointLogRef("MDMBaselineBindingsPageV1"),
		map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1}},
		map[string]any{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": limits.PageItems, "default": limits.PageItems}},
	)}
}
