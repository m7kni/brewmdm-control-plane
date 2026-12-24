package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

// DeviceDetailsService is the operator details boundary (#1576). The concrete
// service re-authorizes each request inside its database transaction.
type DeviceDetailsService interface {
	ReadDetails(context.Context, auth.Session, string) (devicemeta.DeviceDetails, error)
	SetDetails(context.Context, auth.Session, string, string, devicemeta.DetailsInput) (devicemeta.MutationReceipt, error)
	ExportDetails(context.Context, auth.Session) ([]byte, error)
	ExportDetailsPart(context.Context, auth.Session, string) (devicemeta.ExportPart, error)
	PreviewImport(context.Context, auth.Session, string) (devicemeta.ImportPreview, error)
	ApplyImport(context.Context, auth.Session, string, devicemeta.ImportInput) (devicemeta.ImportReceipt, error)
	ChangeTags(context.Context, auth.Session, devicemeta.TagsInput) (devicemeta.TagsReceipt, error)
	ListAttachments(context.Context, auth.Session, string) (devicemeta.AttachmentList, error)
	ReadAttachment(context.Context, auth.Session, string, string) (devicemeta.AttachmentContent, error)
	AddAttachment(context.Context, auth.Session, string, devicemeta.AttachmentUpload) (devicemeta.Attachment, error)
	RemoveAttachment(context.Context, auth.Session, string, string) error
}

type DeviceDetailsRoutesConfig struct {
	Sessions        OwnerEnrollmentSessions
	Service         DeviceDetailsService
	ExpectedOrigin  string
	ResponseBytes   uint64
	AttachmentBytes uint64
}

// MountDeviceDetailsRoutes mounts the details read, edit, export and CSV import.
// A full-access Owner credential uses the metadata management boundary for
// edit and import, including preview; group-fact checks still apply to writes.
func MountDeviceDetailsRoutes(router chi.Router, config DeviceDetailsRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) ||
		config.AttachmentBytes == 0 || config.AttachmentBytes >= uint64(math.MaxInt64)-attachmentMultipartOverheadBytes {
		return errors.New("complete device details route dependencies are required")
	}
	routes := deviceDetailsRoutes{
		service:         config.Service,
		attachmentBytes: config.AttachmentBytes,
		deviceMetadataRoutes: deviceMetadataRoutes{
			config:  DeviceMetadataRoutesConfig{ExpectedOrigin: config.ExpectedOrigin, Limits: devicemeta.Limits{ResponseBytes: config.ResponseBytes}},
			browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		},
	}
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/details", agentOperation{authz.FleetMetadataRead, routes.read})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/details", agentOperation{authz.FleetMetadataManage, routes.set})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/attachments", agentOperation{authz.FleetMetadataRead, routes.listAttachments})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/attachments", agentOperation{authz.FleetMetadataManage, routes.uploadAttachment})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/attachments/{attachmentId}/content", agentOperation{authz.FleetMetadataRead, routes.downloadAttachment})
	router.Method(http.MethodDelete, "/api/v1/devices/{deviceId}/attachments/{attachmentId}", agentOperation{authz.FleetMetadataManage, routes.removeAttachment})
	router.Method(http.MethodGet, "/api/v1/device-details/export", agentOperation{authz.FleetMetadataRead, routes.export})
	router.Method(http.MethodPost, "/api/v1/device-details/import/preview", agentOperation{authz.FleetMetadataManage, routes.previewImport})
	router.Method(http.MethodPost, "/api/v1/device-details/import", agentOperation{authz.FleetMetadataManage, routes.applyImport})
	router.Method(http.MethodPost, "/api/v1/device-tags", agentOperation{authz.FleetMetadataManage, routes.changeTags})
	return nil
}

type deviceDetailsRoutes struct {
	deviceMetadataRoutes
	service         DeviceDetailsService
	attachmentBytes uint64
}

func (routes deviceDetailsRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	session, deviceID, ok := routes.getSessionAndDevice(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ReadDetails(request.Context(), session, deviceID)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

func (routes deviceDetailsRoutes) set(writer http.ResponseWriter, request *http.Request) {
	routes.mutate(writer, request, func(session auth.Session, deviceID, _ string, key string) (devicemeta.MutationReceipt, error) {
		var raw json.RawMessage
		var fields map[string]json.RawMessage
		if !routes.decode(request, &raw) || json.Unmarshal(raw, &fields) != nil || fields == nil {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		if value, present := fields["logicalName"]; present {
			// A null metadata field requests a clear, not an omitted field.
			var name *string
			if len(fields) != 1 || json.Unmarshal(value, &name) != nil {
				return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
			}
			writer, ok := routes.service.(interface {
				SetLogicalName(context.Context, auth.Session, string, string, *string) (devicemeta.MutationReceipt, error)
			})
			if !ok {
				return devicemeta.MutationReceipt{}, devicemeta.ErrUnavailable
			}
			return writer.SetLogicalName(request.Context(), session, deviceID, key, name)
		}
		var input devicemeta.DetailsInput
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		return routes.service.SetDetails(request.Context(), session, deviceID, key, input)
	})
}

// An export is one whole file, or with a part query one of several.
const (
	deviceDetailsFirstPart      = "first"
	deviceDetailsNextPartHeader = "X-BrewMDM-Device-Details-Next-Part"
)

func (routes deviceDetailsRoutes) export(writer http.ResponseWriter, request *http.Request) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	after := query.Get("part")
	if !routes.validGET(request) || err != nil || request.URL.RawQuery != "" && (len(query) != 1 || len(query["part"]) != 1 || after == "") {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var part devicemeta.ExportPart
	switch after {
	case "":
		part.Document, err = routes.service.ExportDetails(request.Context(), session)
	case deviceDetailsFirstPart:
		part, err = routes.service.ExportDetailsPart(request.Context(), session, "")
	default:
		part, err = routes.service.ExportDetailsPart(request.Context(), session, after)
	}
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	if part.Next != "" {
		writer.Header().Set(deviceDetailsNextPartHeader, part.Next)
	}
	writer.Header().Set("Content-Type", "text/csv; charset=utf-8")
	writer.Header().Set("Content-Disposition", `attachment; filename="device-details.csv"`)
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	// #nosec G705 -- server-encoded CSV export, served as text/csv with nosniff and an attachment disposition.
	_, _ = writer.Write(part.Document)
}

type deviceDetailsImportPreviewRequest struct {
	CSV string `json:"csv"`
}

func (routes deviceDetailsRoutes) previewImport(writer http.ResponseWriter, request *http.Request) {
	var input deviceDetailsImportPreviewRequest
	if !routes.validSearchRequest(request) || !routes.decode(request, &input) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	preview, err := routes.service.PreviewImport(request.Context(), session, input.CSV)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, preview)
}

func (routes deviceDetailsRoutes) applyImport(writer http.ResponseWriter, request *http.Request) {
	var input devicemeta.ImportInput
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !routes.validMutation(request) || request.URL.RawQuery != "" || !routes.decode(request, &input) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	receipt, err := routes.service.ApplyImport(request.Context(), session, key, input)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, receipt)
}

// changeTags adds and removes tags on one or more devices. A tag change is its
// own inverse and a repeat changes nothing, so it takes no Idempotency-Key.
func (routes deviceDetailsRoutes) changeTags(writer http.ResponseWriter, request *http.Request) {
	var input devicemeta.TagsInput
	if !routes.validSearchRequest(request) || !routes.decode(request, &input) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	receipt, err := routes.service.ChangeTags(request.Context(), session, input)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, receipt)
}

func deviceReadOnlyFieldsSchema(fields ...string) map[string]any {
	return map[string]any{
		"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": fields},
		"description": "Fields that determine device access and require fleet-wide access to edit. Other permissions still apply.",
	}
}

func addDeviceDetailsOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	text := map[string]any{"type": "string"}
	nullableText := map[string]any{"type": []string{"string", "null"}}
	nullableBoolean := map[string]any{"type": []string{"boolean", "null"}}
	nullableDateTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	count := map[string]any{"type": "integer", "minimum": 0}
	nullableDate := map[string]any{"type": []string{"string", "null"}, "format": "date"}
	price := map[string]any{"type": []string{"string", "null"}, "pattern": `^[0-9]+(\.[0-9]+)?$`, "description": "Exact non-negative decimal without a currency symbol."}
	requiredEdit := []string{"assetTag", "department", "location"}
	purchaseFields := []string{"purchaseDate", "supplier", "orderNumber", "warrantyEnd", "leaseEnd", "price"}
	inputProperties := map[string]any{
		"assetTag": nullableText, "department": nullableText, "location": nullableText,
		"purchaseDate": nullableDate, "supplier": nullableText, "orderNumber": nullableText,
		"warrantyEnd": nullableDate, "leaseEnd": nullableDate, "price": price,
	}
	readable := append([]string{"custodian", "assetTag", "department", "location", "notes"}, purchaseFields...)
	readProperties := maps.Clone(inputProperties)
	readProperties["custodian"], readProperties["notes"] = nullableText, nullableText
	readProperties["tags"] = map[string]any{"type": "array", "items": text, "description": "Free-form tags. Changed through the device tags route, never by a details edit or import."}
	schemas["DeviceDetailsV1"] = closedOpenAPIObject(append(slices.Clone(readable), "tags"), readProperties)
	schemas["DeviceTagsChangeV1"] = closedOpenAPIObject([]string{"deviceIds", "add", "remove"}, map[string]any{
		"deviceIds": map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "items": uuid, "description": "One device, or many for a bulk change. At most one CSV import's rows."},
		"add":       map[string]any{"type": "array", "items": text, "description": "Tags to add. Matched without regard to case."},
		"remove":    map[string]any{"type": "array", "items": text, "description": "Tags to remove. A tag cannot be in both lists."},
	})
	schemas["DeviceTagsReceiptV1"] = closedOpenAPIObject([]string{"changed", "unchanged", "recordedAt"}, map[string]any{"changed": count, "unchanged": count, "recordedAt": map[string]any{"type": "string", "format": "date-time"}})
	schemas["DeviceAppleBusinessFactsV1"] = closedOpenAPIObject([]string{"state", "orgDeviceId", "productFamily", "listedAt", "activationLockLocked", "activationLockType", "migrationCapable", "migrationStatus", "migrationDeadline", "detailObservedAt"}, map[string]any{
		"state": map[string]any{"enum": []string{"not_configured", "unknown", "correlated"}}, "orgDeviceId": nullableText, "productFamily": nullableText, "listedAt": nullableDateTime,
		"activationLockLocked": nullableBoolean, "activationLockType": nullableText, "migrationCapable": nullableBoolean, "migrationStatus": nullableText, "migrationDeadline": nullableDateTime, "detailObservedAt": nullableDateTime,
	})
	schemas["DeviceDetailsReadV1"] = closedOpenAPIObject([]string{"deviceId", "serialNumber", "details", "updatedAt", "updatedByUserId", "appleBusiness"}, map[string]any{
		"readOnlyFields": deviceReadOnlyFieldsSchema(append(slices.Clone(readable), "tags", "directory")...), "deviceId": uuid, "serialNumber": nullableText, "details": ref("DeviceDetailsV1"), "updatedAt": nullableDateTime, "updatedByUserId": nullableText, "appleBusiness": ref("DeviceAppleBusinessFactsV1"),
	})
	schemas["DeviceDetailsInputV1"] = closedOpenAPIObject(requiredEdit, inputProperties)
	schemas["DeviceDetailsReceiptV1"] = closedOpenAPIObject([]string{"action", "deviceId", "subjectId", "recordedAt", "replayed"}, map[string]any{"action": map[string]any{"const": "details.set"}, "deviceId": uuid, "subjectId": uuid, "recordedAt": map[string]any{"type": "string", "format": "date-time"}, "replayed": map[string]any{"type": "boolean"}})
	schemas["DeviceDetailsImportPreviewRequestV1"] = closedOpenAPIObject([]string{"csv"}, map[string]any{"csv": text})
	schemas["DeviceDetailsImportRequestV1"] = closedOpenAPIObject([]string{"csv", "planDigest"}, map[string]any{"csv": text, "planDigest": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}})
	schemas["DeviceDetailsImportCountsV1"] = closedOpenAPIObject([]string{"changed", "unchanged", "unmatched", "conflict", "invalid"}, map[string]any{"changed": count, "unchanged": count, "unmatched": count, "conflict": count, "invalid": count})
	schemas["DeviceDetailsImportProblemV1"] = closedOpenAPIObject([]string{"code", "column"}, map[string]any{
		"code": map[string]any{"enum": []string{"empty", "malformed", "unknown_column", "duplicate_column", "missing_serial_column", "no_detail_columns", "too_many_rows"}}, "column": nullableText,
	})
	schemas["DeviceDetailsImportRowV1"] = closedOpenAPIObject([]string{"line", "serialNumber", "deviceId", "deviceName", "outcome", "reason", "changes"}, map[string]any{
		"line": map[string]any{"type": "integer", "minimum": 1}, "serialNumber": text, "deviceId": nullableText, "deviceName": nullableText,
		"outcome": map[string]any{"enum": []string{"change", "unchanged", "unmatched", "conflict", "invalid"}}, "reason": nullableText,
		"changes": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"field", "from", "to"}, map[string]any{"field": map[string]any{"enum": readable}, "from": nullableText, "to": nullableText})},
	})
	schemas["DeviceDetailsImportPreviewV1"] = closedOpenAPIObject([]string{"problem", "planDigest", "counts", "rows"}, map[string]any{
		"problem": map[string]any{"oneOf": []any{ref("DeviceDetailsImportProblemV1"), map[string]any{"type": "null"}}}, "planDigest": text, "counts": ref("DeviceDetailsImportCountsV1"),
		"rows": map[string]any{"type": "array", "items": ref("DeviceDetailsImportRowV1")},
	})
	schemas["DeviceDetailsImportReceiptV1"] = closedOpenAPIObject([]string{"importId", "appliedAt", "counts", "replayed"}, map[string]any{"importId": uuid, "appliedAt": map[string]any{"type": "string", "format": "date-time"}, "counts": ref("DeviceDetailsImportCountsV1"), "replayed": map[string]any{"type": "boolean"}})
	deviceID := []map[string]any{{"name": "deviceId", "in": "path", "required": true, "schema": uuid}}
	read := waveSixBrowserOperation("Read a device's operator details beside what Apple Business reports for it", nil, ref("DeviceDetailsReadV1"), "200")
	read["parameters"] = deviceID
	edit := map[string]any{"oneOf": []any{ref("DeviceDetailsInputV1"), closedOpenAPIObject([]string{"logicalName"}, map[string]any{"logicalName": nullableText})}}
	set := waveSixBrowserOperation("Set or clear just the logical name, or replace a device's directly editable details, including purchasing. Null clears a field; omission from a details replacement also clears a purchasing field. Requires Idempotency-Key", edit, ref("DeviceDetailsReceiptV1"), "200")
	set["parameters"] = deviceID
	paths["/api/v1/devices/{deviceId}/details"] = map[string]any{"get": read, "post": set}
	export := waveSixBrowserOperation("Download every active device's operator details as the CSV file an import accepts. 409 means no one import takes the whole export: request it in parts", nil, nil, "200")
	export["parameters"] = []map[string]any{{"name": "part", "in": "query", "required": false, "schema": map[string]any{"anyOf": []any{map[string]any{"const": deviceDetailsFirstPart}, uuid}}, "description": "Download one file of several, each of which an import accepts whole: first, then the value of " + deviceDetailsNextPartHeader + " until a response has none. 409 means one device is more than an import takes"}}
	exported := export["responses"].(map[string]any)["200"].(map[string]any)
	exported["content"] = map[string]any{"text/csv": map[string]any{"schema": text}}
	exported["headers"].(map[string]any)[deviceDetailsNextPartHeader] = map[string]any{"schema": uuid, "description": "The next part. Absent on the last part and on a whole export"}
	paths["/api/v1/device-details/export"] = map[string]any{"get": export}
	paths["/api/v1/device-details/import/preview"] = map[string]any{"post": waveSixBrowserOperation("Validate a CSV file keyed by serial number against the fleet and return the plan an import would apply. Writes no device metadata and rejects Idempotency-Key", ref("DeviceDetailsImportPreviewRequestV1"), ref("DeviceDetailsImportPreviewV1"), "200")}
	paths["/api/v1/device-tags"] = map[string]any{"post": waveSixBrowserOperation("Add and remove free-form tags on one or more devices in one transaction. All devices change or none does. A repeat changes nothing, so it rejects Idempotency-Key", ref("DeviceTagsChangeV1"), ref("DeviceTagsReceiptV1"), "200")}
	paths["/api/v1/device-details/import"] = map[string]any{"post": waveSixBrowserOperation("Apply exactly the previewed plan of a CSV file in one transaction. Requires Idempotency-Key. 409 means the plan is stale or the key was reused with a different request", ref("DeviceDetailsImportRequestV1"), ref("DeviceDetailsImportReceiptV1"), "200")}

	schemas["DeviceAttachmentV1"] = closedOpenAPIObject(
		[]string{"id", "deviceId", "fileName", "mediaType", "byteSize", "sha256", "uploadedByUserId", "uploadedAt"},
		map[string]any{
			"id": uuid, "deviceId": uuid, "fileName": text, "mediaType": text,
			"byteSize":         map[string]any{"type": "integer", "minimum": 1},
			"sha256":           map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
			"uploadedByUserId": uuid, "uploadedAt": map[string]any{"type": "string", "format": "date-time"},
		},
	)
	schemas["DeviceAttachmentListV1"] = closedOpenAPIObject(
		[]string{"deviceId", "items", "maximumAttachmentBytes", "maximumAttachmentsPerDevice"},
		map[string]any{
			"deviceId":                    uuid,
			"items":                       map[string]any{"type": "array", "items": ref("DeviceAttachmentV1")},
			"maximumAttachmentBytes":      count,
			"maximumAttachmentsPerDevice": count,
		},
	)
	deviceAndAttachmentID := []map[string]any{
		{"name": "deviceId", "in": "path", "required": true, "schema": uuid},
		{"name": "attachmentId", "in": "path", "required": true, "schema": uuid},
	}
	listAttachments := waveSixBrowserOperation("List files attached to a device record together with the protocol bounds", nil, ref("DeviceAttachmentListV1"), "200")
	listAttachments["parameters"] = deviceID
	uploadAttachment := waveSixBrowserOperation("Attach one file to a device record within the protocol size and count bounds as multipart/form-data (file part). Audited without recording the file name or contents", nil, ref("DeviceAttachmentV1"), "201")
	uploadAttachment["parameters"] = deviceID
	uploadAttachment["requestBody"] = map[string]any{
		"required": true,
		"content": map[string]any{
			"multipart/form-data": map[string]any{
				"schema": map[string]any{
					"type":       "object",
					"required":   []string{"file"},
					"properties": map[string]any{"file": map[string]any{"type": "string", "format": "binary"}},
				},
			},
		},
	}
	uploadAttachment["responses"].(map[string]any)["413"] = map[string]any{"description": "Attachment exceeds size bound"}
	paths["/api/v1/devices/{deviceId}/attachments"] = map[string]any{"get": listAttachments, "post": uploadAttachment}
	removeAttachment := waveSixBrowserOperation("Delete an attached file from a device record. Audited without recording the file name or contents", nil, nil, "204")
	removeAttachment["parameters"] = deviceAndAttachmentID
	paths["/api/v1/devices/{deviceId}/attachments/{attachmentId}"] = map[string]any{"delete": removeAttachment}
	downloadAttachment := waveSixBrowserOperation("Download the stored bytes of one device attachment", nil, nil, "200")
	downloadAttachment["parameters"] = deviceAndAttachmentID
	downloadAttachment["responses"].(map[string]any)["200"].(map[string]any)["content"] = map[string]any{
		"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}},
	}
	paths["/api/v1/devices/{deviceId}/attachments/{attachmentId}/content"] = map[string]any{"get": downloadAttachment}
	addBrowserSessionPaths(document, paths)
}
