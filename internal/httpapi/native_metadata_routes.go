package httpapi

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

const nativeMetadataPath = "/api/v1/mdm/enrolments/{enrolmentId}/operator-metadata"

type nativeMetadataService interface {
	ReadNativeMetadata(context.Context, auth.Session, string) (devicemeta.NativeMetadata, error)
	SetNativeDirectoryAssignment(context.Context, auth.Session, string, string, devicemeta.DirectoryInput) (devicemeta.MutationReceipt, error)
	SetNativeDetails(context.Context, auth.Session, string, string, map[string]*string) (devicemeta.MutationReceipt, error)
}

func (routes deviceMetadataRoutes) mountNativeMetadata(router chi.Router) {
	router.Method(http.MethodGet, nativeMetadataPath, agentOperation{authz.FleetMetadataRead, routes.nativeMetadataRead})
	router.Method(http.MethodPost, nativeMetadataPath+"/directory", agentOperation{authz.FleetMetadataManage, routes.nativeMetadataDirectory})
	router.Method(http.MethodPost, nativeMetadataPath+"/details", agentOperation{authz.FleetMetadataManage, routes.nativeMetadataDetails})
}

func (routes deviceMetadataRoutes) nativeMetadataRead(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "enrolmentId")
	if !routes.validGET(r) || r.URL.RawQuery != "" || !canonicalid.Valid(id) {
		routes.failure(w, http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(nativeMetadataService)
	if !ok {
		routes.failure(w, http.StatusServiceUnavailable)
		return
	}
	result, err := service.ReadNativeMetadata(r.Context(), session, id)
	if err != nil {
		routes.serviceFailure(w, err)
		return
	}
	routes.json(w, http.StatusOK, result)
}

func (routes deviceMetadataRoutes) nativeMetadataDirectory(w http.ResponseWriter, r *http.Request) {
	var input devicemeta.DirectoryInput
	routes.nativeMetadataMutation(w, r, &input, func(service nativeMetadataService, session auth.Session, id, key string) (devicemeta.MutationReceipt, error) {
		return service.SetNativeDirectoryAssignment(r.Context(), session, id, key, input)
	})
}

func (routes deviceMetadataRoutes) nativeMetadataDetails(w http.ResponseWriter, r *http.Request) {
	var input map[string]*string
	routes.nativeMetadataMutation(w, r, &input, func(service nativeMetadataService, session auth.Session, id, key string) (devicemeta.MutationReceipt, error) {
		return service.SetNativeDetails(r.Context(), session, id, key, input)
	})
}

func (routes deviceMetadataRoutes) nativeMetadataMutation(w http.ResponseWriter, r *http.Request, input any, apply func(nativeMetadataService, auth.Session, string, string) (devicemeta.MutationReceipt, error)) {
	id := chi.URLParam(r, "enrolmentId")
	key, ok := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	if !ok || !routes.validMutation(r) || r.URL.RawQuery != "" || !canonicalid.Valid(id) {
		routes.failure(w, http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	if !routes.decode(r, input) {
		routes.failure(w, http.StatusBadRequest)
		return
	}
	service, ok := routes.config.Service.(nativeMetadataService)
	if !ok {
		routes.failure(w, http.StatusServiceUnavailable)
		return
	}
	result, err := apply(service, session, id, key)
	if err != nil {
		routes.serviceFailure(w, err)
		return
	}
	if result.DeviceID != id || result.Action == "" || !canonicalid.Valid(result.SubjectID) || result.RecordedAt.IsZero() {
		routes.failure(w, http.StatusServiceUnavailable)
		return
	}
	routes.json(w, http.StatusOK, result)
}

func addNativeMetadataOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableText := map[string]any{"type": []string{"string", "null"}}
	schemas["MDMOperatorFieldV1"] = closedOpenAPIObject([]string{"value", "editedByUserId", "editedAt"}, map[string]any{
		"value": nullableText, "editedByUserId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"editedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
	})
	schemas["MDMOperatorDetailsV1"] = closedOpenAPIObject([]string{"assetTag", "department", "location"}, map[string]any{"assetTag": ref("MDMOperatorFieldV1"), "department": ref("MDMOperatorFieldV1"), "location": ref("MDMOperatorFieldV1")})
	schemas["MDMOperatorDetailsInputV1"] = map[string]any{"oneOf": []any{closedOpenAPIObject([]string{}, map[string]any{"assetTag": nullableText, "department": nullableText, "location": nullableText}), closedOpenAPIObject([]string{"logicalName"}, map[string]any{"logicalName": nullableText})}}
	schemas["MDMOperatorMetadataV1"] = closedOpenAPIObject([]string{"directory", "details"}, map[string]any{"readOnlyFields": deviceReadOnlyFieldsSchema("directory", "assetTag", "department", "location"), "directory": ref("DeviceDirectoryViewV1"), "details": ref("MDMOperatorDetailsV1")})
	schemas["MDMOperatorMetadataReceiptV1"] = closedOpenAPIObject([]string{"action", "deviceId", "subjectId", "recordedAt", "replayed"}, map[string]any{
		"action":     map[string]any{"enum": []string{"mdm.directory.assign", "mdm.directory.clear", "mdm.details.set"}},
		"deviceId":   map[string]any{"type": "string", "format": "uuid", "description": "The exact MDM enrolment ID, not an agent endpoint"},
		"subjectId":  map[string]any{"type": "string", "format": "uuid"},
		"recordedAt": map[string]any{"type": "string", "format": "date-time"},
		"replayed":   map[string]any{"type": "boolean"},
	})
	pathID := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	read := waveSixBrowserOperation("Read an organisation-owned enrolment's current holder, its history and operator details", nil, ref("MDMOperatorMetadataV1"), "200")
	read["parameters"] = []map[string]any{pathID}
	paths[nativeMetadataPath] = map[string]any{"get": read}
	for _, mutation := range []struct{ suffix, summary, input string }{
		{"/directory", "Assign, share or clear the exact enrolment's current directory holder", "DeviceDirectoryAssignmentInputV1"},
		{"/details", "Edit the explicitly named operator fields, clearing any sent as null", "MDMOperatorDetailsInputV1"},
	} {
		write := waveSixBrowserOperation(mutation.summary, ref(mutation.input), ref("MDMOperatorMetadataReceiptV1"), "200")
		write["parameters"] = []map[string]any{pathID, {"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}}
		paths[nativeMetadataPath+mutation.suffix] = map[string]any{"post": write}
	}
	addBrowserSessionPaths(document, paths)
}
