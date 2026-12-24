package httpapi

import (
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

const (
	gitCredentialPath    = "/api/v1/settings/git-credential"     // #nosec G101 -- a route, not credential material.
	gitProposalTokenPath = "/api/v1/settings/git-proposal-token" // #nosec G101 -- a route.
	gitRefreshPath       = "/api/v1/fleet-config/git-refresh"
)

func (routes runtimeSettingsRoutes) readGitCredential(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	handle := routes.config.GitCredential.Read
	if request.URL.Path == gitProposalTokenPath {
		handle = routes.config.GitCredential.ReadProposal
	}
	view, err := handle(request.Context(), session)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes runtimeSettingsRoutes) saveGitCredential(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ExpectedRevision *int64  `json:"expectedRevision"`
		Token            *string `json:"token"`
	}
	decoder := notificationRoutes{browser: routes.browser}
	session, ok := decoder.decode(writer, request, &body, "expectedRevision", "token")
	if !ok {
		return
	}
	if body.ExpectedRevision == nil {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	handle := routes.config.GitCredential.Save
	if request.URL.Path == gitProposalTokenPath {
		handle = routes.config.GitCredential.SaveProposal
	}
	view, err := handle(request.Context(), session, *body.ExpectedRevision, body.Token)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

// readGitRefresh shows the last scheduled comparison. It starts none.
func (routes fleetConfigRoutes) readGitRefresh(writer http.ResponseWriter, request *http.Request) {
	reads := runtimeSettingsRoutes{config: RuntimeSettingsRoutesConfig{ExpectedOrigin: routes.config.ExpectedOrigin}}
	if !reads.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	browser := ownerEnrollmentRoutes{sessions: routes.config.Sessions, expectedOrigin: routes.config.ExpectedOrigin}
	session, ok := browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	status, err := routes.config.Service.ReadGitRefresh(request.Context(), session)
	if err != nil {
		writeFleetConfigFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, status)
}

func addGitCredentialOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	revision := map[string]any{"type": "integer", "minimum": 0}
	schemas["GitCredentialViewV1"] = closedOpenAPIObject([]string{"revision", "saved"}, map[string]any{
		"revision": revision, "saved": map[string]any{"type": "boolean"},
		"needsReplacement": map[string]any{"type": "boolean", "description": "The saved proposal token belongs to another repository. Enter it again for the current repository."},
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}
	responses := func(extra map[string]any) map[string]any {
		out := map[string]any{
			"200": map[string]any{"description": "Whether a token is saved. The token is never returned.", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/GitCredentialViewV1"}}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "Missing authority or confirmation"},
			"503": map[string]any{"description": "Unavailable"},
		}
		for status, response := range extra {
			out[status] = response
		}
		return out
	}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	add := func(path, label, purpose string) {
		paths[path] = map[string]any{
			"get": map[string]any{"summary": "Read whether a " + label + " is saved", "description": "Requires governance.read.", "security": security, "parameters": []map[string]any{csrf}, "responses": responses(nil)},
			"put": map[string]any{
				"summary":     "Replace or remove the " + label,
				"description": "Requires governance.mutate. A browser needs recent session confirmation. " + purpose + " Saving null removes it.",
				"security":    security,
				"parameters":  []map[string]any{csrf, {"name": "Origin", "in": "header", "required": true, "schema": text}},
				"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"expectedRevision", "token"}, map[string]any{
					"expectedRevision": revision, "token": map[string]any{"type": []string{"string", "null"}, "writeOnly": true},
				})}}},
				"responses": responses(map[string]any{"409": map[string]any{"description": "Changed since it was read"}}),
			},
		}
	}
	add(gitCredentialPath, "repository token", "The token reads the configuration repository saved in Settings, and is sent only to the GitHub API.")
	add(gitProposalTokenPath, "proposal token", "This optional token can write contents and open pull requests in the saved GitHub repository. Reads never use it.")
	addBrowserSessionPaths(document, paths)
}

func addGitRefreshOpenAPI(document map[string]any, definitions map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	text, timestamp := map[string]any{"type": "string"}, map[string]any{"type": "string", "format": "date-time"}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	refresh := closedOpenAPIObject([]string{"repository", "ref", "environment", "attemptedAt", "resources"}, map[string]any{
		"repository": text, "ref": text, "environment": text, "attemptedAt": timestamp, "commit": text, "observedAt": timestamp,
		"resources": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"kind", "key", "action"}, map[string]any{
			"kind": text, "key": text, "action": enum("create", "update", "adopt", "delete", "noop", "unmanaged"),
		})},
		"adeDefinitions": definitions, "failingSince": timestamp, "cause": enum(fleetconfig.GitRefreshCauses()...),
	})
	refresh["description"] = "commit, observedAt, resources and adeDefinitions are the last successful comparison. While failingSince is present they are out of date."
	schemas["GitRefreshStatusV1"] = closedOpenAPIObject([]string{"connected", "refresh"}, map[string]any{
		"connected": map[string]any{"type": "boolean"}, "refresh": map[string]any{"oneOf": []any{refresh, map[string]any{"type": "null"}}},
	})
	addGitWebhookDeliveryOpenAPI(paths)
	paths[gitRefreshPath] = map[string]any{"get": map[string]any{
		"summary":     "Read the last scheduled comparison with Git",
		"description": "Requires fleet-config:plan. The server compares the saved repository every hour, and after a verified push, a change to the connection or an applied plan. It applies nothing.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters":  []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Last comparison of the saved connection", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/GitRefreshStatusV1"}}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "Missing authority"},
			"503": map[string]any{"description": "Unavailable"},
		},
	}}
}
