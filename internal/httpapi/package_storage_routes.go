package httpapi

import (
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
)

const packageStoragePath = "/api/v1/settings/package-storage"

func (routes runtimeSettingsRoutes) readPackageStorage(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) || !emptyBody(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.PackageStorage.Read(request.Context(), session)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes runtimeSettingsRoutes) savePackageStorage(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ExpectedRevision *int64                    `json:"expectedRevision"`
		Connection       *packagebucket.Connection `json:"connection"`
	}
	decoder := notificationRoutes{browser: routes.browser}
	session, ok := decoder.decode(writer, request, &body, "expectedRevision", "connection")
	if !ok {
		return
	}
	if body.ExpectedRevision == nil {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	view, err := routes.config.PackageStorage.Save(request.Context(), session, *body.ExpectedRevision, body.Connection)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func addPackageStorageOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	revision := map[string]any{"type": "integer", "minimum": 0}
	connection := closedOpenAPIObject([]string{"endpoint", "region", "bucket", "accessKeyId", "secretAccessKey"}, map[string]any{
		"endpoint": map[string]any{"type": "string", "format": "uri"}, "region": text, "bucket": text, "prefix": text, "accessKeyId": text,
		"secretAccessKey": map[string]any{"type": "string", "writeOnly": true},
	})
	schemas["PackageStorageViewV1"] = closedOpenAPIObject([]string{"revision", "restartPending", "location", "endpoint", "region", "bucket", "prefix", "accessKeyId"}, map[string]any{
		"revision": revision, "restartPending": map[string]any{"type": "boolean"},
		"location": map[string]any{"type": "string", "enum": []string{"directory", "bucket"}},
		"endpoint": text, "region": text, "bucket": text, "prefix": text, "accessKeyId": text,
	})
	operation := func(summary, description string, body map[string]any) map[string]any {
		parameters := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}}
		responses := map[string]any{
			"200": map[string]any{"description": "Saved package storage", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/PackageStorageViewV1"}}}},
			"401": map[string]any{"description": "Invalid browser session or CSRF"},
			"403": map[string]any{"description": "Missing authority or confirmation"},
			"503": map[string]any{"description": "Unavailable"},
		}
		op := map[string]any{
			"summary": summary, "description": description, "responses": responses,
			"security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		}
		if body != nil {
			parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text})
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}
			responses["400"] = map[string]any{"description": "Invalid connection or request"}
			responses["409"] = map[string]any{"description": "Setting changed since it was read"}
			responses["422"] = map[string]any{"description": "The bucket did not pass its test, so nothing was saved"}
		}
		op["parameters"] = parameters
		return op
	}
	paths[packageStoragePath] = map[string]any{
		"get": operation("Read where packages are stored", "Requires governance.read. The secret key is never returned.", nil),
		"put": operation("Choose where packages are stored", "Requires governance.mutate. A browser needs recent session confirmation. A bucket is saved only after a test object has been written, read back and deleted in it. A null connection returns to the start-up directories. Each node applies the change when it next starts, and no package is copied.", closedOpenAPIObject([]string{"expectedRevision", "connection"}, map[string]any{
			"expectedRevision": revision, "connection": map[string]any{"oneOf": []any{connection, map[string]any{"type": "null"}}},
		})),
	}
	addBrowserSessionPaths(document, paths)
}
