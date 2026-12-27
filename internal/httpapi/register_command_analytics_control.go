package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type CommandAnalyticsControlSessions interface {
	PairedGeneralSession(*http.Request) (auth.Session, error)
}
type CommandAnalyticsControlService interface {
	SetUserOriginEnabled(context.Context, bool, string, string) error
	UserOriginEnabled(context.Context, string, string) (bool, error)
}

type CommandAnalyticsControlRoutesConfig struct {
	Sessions       CommandAnalyticsControlSessions
	Service        CommandAnalyticsControlService
	ExpectedOrigin string
}

func registerCommandAnalyticsControlRoutes(router chi.Router, config *CommandAnalyticsControlRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("command analytics control dependencies are required")
	}
	routes := commandAnalyticsControlRoutes{config: *config}
	// The agent capability matches commandanalyticscontrol.ReadCapability,
	// which the service rechecks.
	router.Method(http.MethodGet, "/api/v1/command-analytics/user-origin/control", agentOperation{authz.CommandsRead, routes.get})
	// The write remains structural Owner or Admin authority, including for the issuer of an agent credential.
	router.Method(http.MethodPut, "/api/v1/command-analytics/user-origin/control", agentOperation{"", routes.put})
	return nil
}

type commandAnalyticsControlRoutes struct {
	config CommandAnalyticsControlRoutesConfig
}

// session is the paired browser session, or the agent grant the router
// admitted, which carries no session ID.
func (r commandAnalyticsControlRoutes) session(request *http.Request) (auth.Session, error) {
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		return actor, nil
	}
	return r.config.Sessions.PairedGeneralSession(request)
}

func (r commandAnalyticsControlRoutes) get(w http.ResponseWriter, request *http.Request) {
	if request == nil || request.URL.ForceQuery || request.URL.RawQuery != "" || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := r.session(request)
	if err != nil {
		writeSessionFailure(w, err)
		return
	}
	enabled, err := r.config.Service.UserOriginEnabled(request.Context(), session.UserID, session.ID)
	if errors.Is(err, auth.ErrOwnerSessionForbidden) {
		writeFailure(w, FailureSet{Authorization: err})
		return
	}
	if errors.Is(err, auth.ErrOwnerSessionUnavailable) {
		writeFailure(w, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		Enabled bool `json:"enabled"`
	}{Enabled: enabled})
}

func (r commandAnalyticsControlRoutes) put(w http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" || !ownerTransportHeader(request, "Origin", r.config.ExpectedOrigin) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := r.session(request)
	if err != nil {
		writeSessionFailure(w, err)
		return
	}
	enabled, ok := decodeCommandAnalyticsControl(request, w)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	err = r.config.Service.SetUserOriginEnabled(request.Context(), enabled, session.UserID, session.ID)
	if errors.Is(err, auth.ErrOwnerSessionForbidden) {
		writeFailure(w, FailureSet{Authorization: err})
		return
	}
	if errors.Is(err, auth.ErrOwnerSessionUnavailable) {
		writeFailure(w, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeCommandAnalyticsControl(request *http.Request, writer http.ResponseWriter) (bool, bool) {
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 64))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') || !decoder.More() {
		return false, false
	}
	key, err := decoder.Token()
	if err != nil || key != "enabled" {
		return false, false
	}
	var enabled *bool
	if err := decoder.Decode(&enabled); err != nil || enabled == nil || decoder.More() {
		return false, false
	}
	closingToken, err := decoder.Token()
	if err != nil || closingToken != json.Delim('}') {
		return false, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return false, false
	}
	return *enabled, true
}

func addCommandAnalyticsControlOpenAPI(document map[string]any, config *CommandAnalyticsControlRoutesConfig) {
	if config == nil {
		return
	}
	paths := document["paths"].(map[string]any)
	path := map[string]any{"put": map[string]any{"summary": "Enable or disable user-origin command analytics", "description": "Requires exact Owner or Admin authority, as a browser session or an admitted Owner or Admin agent credential. Disabling clears the collected user-origin analytics. Audit records the action and actor without the requested setting value.", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": browserSessionHeaders(true), "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enabled"}, map[string]any{"enabled": map[string]any{"type": "boolean"}})}}}, "responses": map[string]any{"204": map[string]any{"description": "Updated"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	path["get"] = map[string]any{"summary": "Read fleet user-origin command analytics control", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}, "responses": map[string]any{"200": map[string]any{"description": "Current persisted control state", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enabled"}, map[string]any{"enabled": map[string]any{"type": "boolean"}})}}}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Service Unavailable"}}}
	paths["/api/v1/command-analytics/user-origin/control"] = path
}
