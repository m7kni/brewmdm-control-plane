package httpapi

import (
	"errors"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

const (
	gitWebhookPath         = "/api/v1/settings/git-webhook"
	gitWebhookDeliveryPath = "/api/v1/fleet-config/git-webhook"
)

func (routes runtimeSettingsRoutes) readGitWebhook(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.GitCredential.ReadWebhook(request.Context(), session)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes runtimeSettingsRoutes) saveGitWebhook(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ExpectedRevision *int64 `json:"expectedRevision"`
		Enabled          *bool  `json:"enabled"`
	}
	decoder := notificationRoutes{browser: routes.browser}
	session, ok := decoder.decode(writer, request, &body, "expectedRevision", "enabled")
	if !ok {
		return
	}
	if body.ExpectedRevision == nil || body.Enabled == nil {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	view, err := routes.config.GitCredential.SaveWebhook(request.Context(), session, *body.ExpectedRevision, *body.Enabled)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

// receiveGitWebhook takes a GitHub delivery. Its signature is the only
// credential, and the most it can cause is one comparison.
func (routes fleetConfigRoutes) receiveGitWebhook(writer http.ResponseWriter, request *http.Request) {
	if !routes.webhookRate.admit(writer, request) {
		return
	}
	event, named := exactSingletonHeaderValue(request, "X-GitHub-Event")
	if request.URL.RawQuery != "" || !named || !exactSingletonHeader(request, "Content-Type", "application/json") || nonEmptyFleetEncoding(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	signature, _ := exactSingletonHeaderValue(request, "X-Hub-Signature-256")
	// A push event larger than a fleet root is refused. The hourly comparison
	// still finds that change.
	body := http.MaxBytesReader(writer, request.Body, int64(fleetRouteBounds.RootBytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	result, err := routes.config.Service.ReceiveGitWebhook(request.Context(), event, signature, body)
	var tooLarge *http.MaxBytesError
	var known fleetconfig.Error
	switch {
	case err == nil:
		writeNoStoreJSON(writer, http.StatusAccepted, map[string]string{"result": result})
	case errors.Is(err, fleetconfig.ErrGitWebhookSignature):
		writeNoStoreJSON(writer, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	case errors.As(err, &tooLarge):
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
	case errors.As(err, &known):
		writeFleetConfigFailure(writer, err)
	default:
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	}
}

func addGitWebhookOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	revision := map[string]any{"type": "integer", "minimum": 0}
	schemas["GitWebhookViewV1"] = closedOpenAPIObject([]string{"revision", "saved"}, map[string]any{
		"revision": revision, "saved": map[string]any{"type": "boolean"},
		"secret": map[string]any{"type": "string", "description": "The new secret, in the answer that creates it and never again."},
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}
	responses := func() map[string]any {
		return map[string]any{
			"200": map[string]any{"description": "Whether a webhook secret is saved", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/GitWebhookViewV1"}}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "Missing authority or confirmation"},
			"503": map[string]any{"description": "Unavailable"},
		}
	}
	write := responses()
	write["409"] = map[string]any{"description": "Changed since it was read"}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	paths[gitWebhookPath] = map[string]any{
		"get": map[string]any{"summary": "Read whether a GitHub webhook secret is saved", "description": "Requires governance.read.", "security": security, "parameters": []map[string]any{csrf}, "responses": responses()},
		"put": map[string]any{
			"summary":     "Create, replace or remove the GitHub webhook secret",
			"description": "Requires governance.mutate. A browser needs recent session confirmation. enabled true creates a new secret and returns it once. An earlier secret stops working. enabled false removes it.",
			"security":    security,
			"parameters":  []map[string]any{csrf, {"name": "Origin", "in": "header", "required": true, "schema": text}},
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"expectedRevision", "enabled"}, map[string]any{
				"expectedRevision": revision, "enabled": map[string]any{"type": "boolean"},
			})}}},
			"responses": write,
		},
	}
	addBrowserSessionPaths(document, paths)
}

func addGitWebhookDeliveryOpenAPI(paths map[string]any) {
	header := func(name, description string) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "description": description, "schema": map[string]any{"type": "string"}}
	}
	paths[gitWebhookDeliveryPath] = map[string]any{"post": map[string]any{
		"summary":     "Receive a GitHub webhook delivery",
		"description": "Authenticated only by the signature of the saved webhook secret. A push to the saved repository and ref asks for a comparison with Git. Nothing in the delivery is used as configuration, and nothing is applied.",
		"security":    []map[string]any{},
		"parameters":  []map[string]any{header("X-GitHub-Event", "push asks for a comparison. ping is answered. Anything else is ignored."), header("X-Hub-Signature-256", "sha256= and the HMAC of the body, in hex")},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}},
		"responses": map[string]any{
			"202": map[string]any{"description": "Verified", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"result"}, map[string]any{
				"result": map[string]any{"type": "string", "enum": []string{fleetconfig.GitWebhookReady, fleetconfig.GitWebhookQueued, fleetconfig.GitWebhookIgnored}},
			})}}},
			"400": map[string]any{"description": "Not a JSON delivery"},
			"401": map[string]any{"description": "The signature does not match, or no secret is saved"},
			"413": map[string]any{"description": "The delivery is too large"},
			"429": map[string]any{"description": "Too many deliveries; the hourly comparison still finds the change"},
			"503": map[string]any{"description": "Unavailable"},
		},
	}}
}
