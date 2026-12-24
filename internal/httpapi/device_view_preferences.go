package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

const deviceViewPreferencesPath = "/api/v1/settings/device-views"

type deviceViewPreferencesService interface {
	ReadDeviceViewPreferences(context.Context, auth.Session) (runtimesettings.DeviceViewPreferences, error)
	SaveDeviceViewPreferences(context.Context, auth.Session, int64, *string, []runtimesettings.PersonalDeviceView) (runtimesettings.DeviceViewPreferences, error)
}

func (routes runtimeSettingsRoutes) readDeviceViewPreferences(service deviceViewPreferencesService, writer http.ResponseWriter, request *http.Request) {
	if !validOwnerOrAgentGET(request, routes.config.ExpectedOrigin) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	actor, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	preferences, err := service.ReadDeviceViewPreferences(request.Context(), actor)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	runtimeSettingsJSON(writer, http.StatusOK, preferences)
}

func (routes runtimeSettingsRoutes) saveDeviceViewPreferences(service deviceViewPreferencesService, writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || request.URL.RawQuery != "" || request.URL.ForceQuery || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	actor, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var mutation struct {
		ExpectedRevision *int64                               `json:"expectedRevision"`
		Columns          json.RawMessage                      `json:"columns"`
		Views            []runtimesettings.PersonalDeviceView `json:"views"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, runtimeSettingsBodyBytes))
	decoder.DisallowUnknownFields()
	var columns *string
	if decoder.Decode(&mutation) != nil || decoder.Decode(&struct{}{}) != io.EOF || mutation.ExpectedRevision == nil || json.Unmarshal(mutation.Columns, &columns) != nil {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	preferences, err := service.SaveDeviceViewPreferences(request.Context(), actor, *mutation.ExpectedRevision, columns, mutation.Views)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	runtimeSettingsJSON(writer, http.StatusOK, preferences)
}

func addDeviceViewPreferencesOpenAPI(document map[string]any) {
	paths, _ := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	limits := runtimesettings.DeviceViewLimitsV1()
	revision := map[string]any{"type": "integer", "minimum": 0}
	columns := map[string]any{"type": []string{"string", "null"}, "maxLength": limits.ColumnsBytes}
	name := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.NameBytes, "description": "A name unique to the caller, bounded in UTF-8 bytes."}
	query := map[string]any{"type": "string", "maxLength": limits.QueryBytes, "description": "Encoded Devices list display parameters, bounded in UTF-8 bytes. They do not contain device records or grant access."}
	schemas["DeviceViewV1"] = closedOpenAPIObject([]string{"name", "query"}, map[string]any{"name": name, "query": query})
	schemas["PersonalDeviceViewV1"] = closedOpenAPIObject([]string{"name", "query", "shared"}, map[string]any{
		"name": name, "query": query, "shared": map[string]any{"type": "boolean"},
	})
	views := map[string]any{"type": "array", "maxItems": limits.Views, "items": map[string]any{"$ref": "#/components/schemas/PersonalDeviceViewV1"}}
	schemas["DeviceViewPreferencesV1"] = closedOpenAPIObject([]string{"revision", "columns", "views", "sharedViews", "canShare"}, map[string]any{
		"revision": revision, "columns": columns, "views": views,
		"sharedViews": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/DeviceViewV1"}},
		"canShare":    map[string]any{"type": "boolean"},
	})
	mutation := closedOpenAPIObject([]string{"expectedRevision", "columns", "views"}, map[string]any{
		"expectedRevision": revision, "columns": columns, "views": views,
	})
	operation := func(summary, description string) map[string]any {
		return map[string]any{
			"summary": summary, "description": description,
			"security":   []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
			"parameters": []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}},
			"responses": map[string]any{
				"200": map[string]any{"description": "Device view preferences", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/DeviceViewPreferencesV1"}}}},
				"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"},
				"403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"},
			},
		}
	}
	read := operation("Read device view preferences", "Requires fleet.read. Only admins with governance.mutate receive views published by other admins.")
	save := operation("Save device view preferences", "Replaces only the caller's preferences, and only if the revision matches (0 for first save). Null columns use the defaults. A view is private unless explicitly shared; publishing requires governance.mutate as well as fleet.read.")
	save["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": mutation}}}
	save["responses"].(map[string]any)["409"] = map[string]any{"description": "The saved preferences changed; reload before writing"}
	paths[deviceViewPreferencesPath] = map[string]any{"get": read, "put": save}
}
