package httpapi

import (
	strictjson "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

type gitProposalRoute struct{ path, parameter, kind, label string }

var gitProposalRoutes = []gitProposalRoute{
	{"/api/v1/fleet-config/git-groups/{groupId}/proposal", "groupId", "DynamicGroup", "dynamic group"},
	{"/api/v1/fleet-config/git-package-assignments/{assignmentId}/proposal", "assignmentId", "PackageAssignment", "package assignment"},
	{"/api/v1/fleet-config/git-app-store-assignments/{assignmentId}/proposal", "assignmentId", "AppStoreAssignment", "App Store assignment"},
}

func (routes fleetConfigRoutes) gitProposal(w http.ResponseWriter, r *http.Request, route gitProposalRoute) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := canonicalid.Read(chi.URLParam(r, route.parameter))
	browser := ownerEnrollmentRoutes{sessions: routes.config.Sessions, expectedOrigin: routes.config.ExpectedOrigin}
	reads := runtimeSettingsRoutes{config: RuntimeSettingsRoutesConfig{ExpectedOrigin: routes.config.ExpectedOrigin}}
	if err != nil || r.URL.RawQuery != "" || r.Method == http.MethodGet && !reads.validRead(r) ||
		r.Method == http.MethodPost && (!browser.validSchemaRequest(r) || r.Body == nil || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	retry, available := routes.budget.admit(session.UserID, time.Now())
	if !available {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	if retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeFailure(w, FailureSet{Budget: errInvalidRequest})
		return
	}
	ctx := r.Context()
	if r.Method == http.MethodGet {
		draft, err := routes.config.Service.ReadGitDraft(ctx, session, id, route.kind, routes.config.gitTransport)
		if err != nil {
			writeFleetConfigFailure(w, err)
			return
		}
		writeNoStoreJSON(w, http.StatusOK, draft)
		return
	}
	var edit fleetconfig.GitEdit
	limit := int64(fleetRouteBounds.ResourceBytes) // #nosec G115 -- bounded by the limits authority.
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || strictjson.Unmarshal(raw, &edit, strictjson.RejectUnknownMembers(true)) != nil || edit.Revision == "" || edit.Target == "" || len(edit.Spec) == 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	// The browser view includes the identity provider display name when the
	// account has no local display name. A bearer uses its issuer's stored name.
	var name string
	if sessions, ok := routes.config.Sessions.(*auth.Store); ok && session.AgentGrant == nil {
		token, csrf, _ := ownerEnrollmentCredentials(r)
		view, err := sessions.GetBrowserSession(ctx, token, csrf)
		if err != nil || !view.Authenticated || view.SessionID != session.ID || view.UserID != session.UserID {
			writeFailure(w, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return
		}
		name = view.DisplayName
	}
	result, err := routes.config.Service.ProposeGitChange(ctx, session, id, route.kind, edit, name, routes.config.gitTransport)
	if errors.Is(err, fleetconfig.ErrProposalChanged) {
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "proposal-changed", "cause": "The Git branch, connection or definition has changed. Review the latest definition before proposing again."})
		return
	}
	if err != nil {
		writeFleetConfigFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, result)
}

func (route gitProposalRoute) addOpenAPI(paths map[string]any, spec, revision, commit map[string]any) {
	text := map[string]any{"type": "string"}
	boolean := map[string]any{"type": "boolean"}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	operation := func(summary, status, description string, output map[string]any) map[string]any {
		return map[string]any{
			"summary": summary, "description": description,
			"security":   []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
			"parameters": []map[string]any{{"name": route.parameter, "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}, {"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}},
			"responses": map[string]any{
				status: map[string]any{"description": summary, "content": content(output)},
				"400":  map[string]any{"description": "Invalid request"},
				"401":  map[string]any{"description": "Invalid session or CSRF"},
				"403":  map[string]any{"description": "Requires fleet-config:apply"},
				"422":  map[string]any{"description": "Definition, connection or GitHub refusal with a safe cause"},
				"429":  map[string]any{"description": "Request limit reached"},
				"503":  map[string]any{"description": "Unavailable"},
			}}
	}
	draft := closedOpenAPIObject([]string{"repository", "ref", "environment", "commit", "revision", "shared", "spec"}, map[string]any{
		"repository": text, "ref": text, "environment": text, "commit": commit, "revision": revision, "shared": boolean, "spec": spec,
	})
	get := operation("Read the "+route.label+" from Git", "200", "The effective definition on the saved branch. When shared is true, choose base or the current environment. Otherwise only the current environment is allowed.", draft)
	post := operation("Open a pull request for the "+route.label, "201", "Use the revision returned by GET. Creates a new branch without merging or applying. auditIncomplete means only the proposal intent was confirmed in the audit log.", closedOpenAPIObject([]string{"url"}, map[string]any{"url": map[string]any{"type": "string", "format": "uri"}, "auditIncomplete": boolean}))
	post["parameters"] = append(post["parameters"].([]map[string]any), map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text})
	post["responses"].(map[string]any)["409"] = map[string]any{"description": "The reviewed revision has changed"}
	post["requestBody"] = map[string]any{"required": true, "content": content(closedOpenAPIObject([]string{"revision", "target", "spec"}, map[string]any{"revision": revision, "target": map[string]any{"type": "string", "enum": []string{"base", "preprod", "prod"}}, "spec": spec}))}
	paths[route.path] = map[string]any{"get": get, "post": post}
}
