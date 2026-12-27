package httpapi

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

// DirectoryUserService is the person-to-device read boundary (#1588). The
// concrete service re-authorizes each request inside its database transaction.
type DirectoryUserService interface {
	ListDirectoryUsers(context.Context, auth.Session, devicemeta.PageInput) (devicemeta.DirectoryUserPage, error)
	ListDirectoryUserDevices(context.Context, auth.Session, string, devicemeta.PageInput) (devicemeta.DirectoryUserDevicePage, error)
}

func (routes deviceMetadataRoutes) mountDirectoryUsers(router chi.Router) {
	router.Method(http.MethodPost, "/api/v1/directory-users/search", agentOperation{authz.FleetMetadataRead, routes.searchDirectoryUsers})
	router.Method(http.MethodGet, "/api/v1/directory-users/{directoryUserId}", agentOperation{authz.FleetMetadataRead, routes.directoryUser})
}

type directoryUserSearchRequest struct {
	Search string `json:"search,omitempty"`
	Cursor string `json:"cursor,omitempty"`
}

// searchDirectoryUsers takes the name in the body, so no one's name is put in a
// URL or its logs.
func (routes deviceMetadataRoutes) searchDirectoryUsers(writer http.ResponseWriter, request *http.Request) {
	var search directoryUserSearchRequest
	if !routes.validSearchRequest(request) || !routes.decode(request, &search) || !validMetadataSearch(search.Search, routes.config.Limits.CursorUTF8Bytes) || !validMetadataSearch(search.Cursor, routes.config.Limits.CursorUTF8Bytes) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if wantsMatchingCSV(request) {
		writeMatchingCSV(writer, request, "people", search.Cursor, routes.config.Limits.ResponseBytes, peopleCSVColumns, func(cursor string) (matchingPage[deviceassignment.DirectoryUser], error) {
			page, err := routes.config.Service.ListDirectoryUsers(request.Context(), session, devicemeta.PageInput{Search: search.Search, Cursor: cursor})
			return matchingPage[deviceassignment.DirectoryUser]{items: page.Items, next: page.NextCursor}, err
		}, routes.serviceFailure)
		return
	}
	result, err := routes.config.Service.ListDirectoryUsers(request.Context(), session, devicemeta.PageInput{Search: search.Search, Cursor: search.Cursor})
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

func (routes deviceMetadataRoutes) directoryUser(writer http.ResponseWriter, request *http.Request) {
	input, ok := routes.pageInput(request, false)
	directoryUserID := chi.URLParam(request, "directoryUserId")
	if !ok || !routes.validGET(request) || !canonicalid.Valid(directoryUserID) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ListDirectoryUserDevices(request.Context(), session, directoryUserID, input)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

func addDirectoryUserOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	text := map[string]any{"type": "string"}
	nullableText := map[string]any{"type": []string{"string", "null"}}
	boolean := map[string]any{"type": "boolean"}
	schemas["DirectoryUserV1"] = closedOpenAPIObject([]string{"id", "provider", "subjectId", "userName", "displayName", "directoryActive", "currentDevices"}, map[string]any{
		"id": uuid, "provider": text, "subjectId": text, "userName": nullableText, "displayName": nullableText,
		"directoryActive": map[string]any{"type": []string{"boolean", "null"}}, "currentDevices": map[string]any{"type": "integer", "minimum": 0},
	})
	schemas["DirectoryUserPageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("DirectoryUserV1")}, "nextCursor": nullableText})
	schemas["DirectoryUserDeviceV1"] = closedOpenAPIObject([]string{"id", "deviceId", "deviceName", "deviceRetired", "source", "verified", "startedAt", "endedAt", "endReason"}, map[string]any{
		"id": uuid, "deviceId": uuid, "deviceName": text, "deviceRetired": boolean, "targetKind": map[string]any{"enum": []string{"enrolment"}}, "source": map[string]any{"enum": []string{"enrolment", "manual", "import"}}, "verified": boolean,
		"startedAt": map[string]any{"type": "string", "format": "date-time"}, "endedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"endReason": map[string]any{"type": []string{"string", "null"}, "enum": []any{"reassigned", "retired", "cleared", nil}},
	})
	schemas["DirectoryUserDevicePageV1"] = closedOpenAPIObject([]string{"user", "items", "nextCursor"}, map[string]any{"user": ref("DirectoryUserV1"), "items": map[string]any{"type": "array", "items": ref("DirectoryUserDeviceV1")}, "nextCursor": nullableText})
	schemas["DirectoryUserSearchV1"] = closedOpenAPIObject([]string{}, map[string]any{"search": text, "cursor": text})
	search := waveSixBrowserOperation("Find the directory users who hold or have held a device, by name, without placing a name in a URL", ref("DirectoryUserSearchV1"), ref("DirectoryUserPageV1"), "200")
	paths["/api/v1/directory-users/search"] = map[string]any{"post": search}
	read := waveSixBrowserOperation("Read a directory user and the devices assigned to them, current ones first", nil, ref("DirectoryUserDevicePageV1"), "200")
	read["parameters"] = []map[string]any{
		{"name": "directoryUserId", "in": "path", "required": true, "schema": uuid},
		{"name": "cursor", "in": "query", "required": false, "schema": text},
	}
	read["responses"].(map[string]any)["404"] = map[string]any{"description": "No directory user with a device has this identity"}
	paths["/api/v1/directory-users/{directoryUserId}"] = map[string]any{"get": read}
	addBrowserSessionPaths(document, paths)
}
