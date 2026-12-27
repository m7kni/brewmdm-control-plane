package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

// DeviceMetadataService is a narrow console route boundary. The concrete
// service re-authorizes each request inside its database transaction.
type DeviceMetadataService interface {
	DirectoryUserService
	ListCustodians(context.Context, auth.Session, string, devicemeta.PageInput) (devicemeta.CustodianPage, error)
	ListNotes(context.Context, auth.Session, string, devicemeta.PageInput) (devicemeta.NotePage, error)
	AssignCustodian(context.Context, auth.Session, string, string, devicemeta.CustodianInput) (devicemeta.MutationReceipt, error)
	SetDirectoryAssignment(context.Context, auth.Session, string, string, devicemeta.DirectoryInput) (devicemeta.MutationReceipt, error)
	CreateNote(context.Context, auth.Session, string, string, devicemeta.NoteCreateInput) (devicemeta.MutationReceipt, error)
	SupersedeNote(context.Context, auth.Session, string, string, string, devicemeta.NoteSupersedeInput) (devicemeta.MutationReceipt, error)
	RedactNote(context.Context, auth.Session, string, string, string) (devicemeta.MutationReceipt, error)
}

type DeviceMetadataRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        DeviceMetadataService
	ExpectedOrigin string
	Limits         devicemeta.Limits
}

func MountDeviceMetadataRoutes(router chi.Router, config DeviceMetadataRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.Limits.PageItems == 0 || config.Limits.CursorUTF8Bytes == 0 || config.Limits.ResponseBytes == 0 || config.Limits.CustodianLabelUTF8Bytes == 0 || config.Limits.NoteBodyUTF8Bytes == 0 ||
		config.Limits.CursorUTF8Bytes >= uint64(math.MaxInt64) || config.Limits.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete device metadata route dependencies are required")
	}
	routes := deviceMetadataRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/custodians", agentOperation{authz.FleetMetadataRead, routes.custodians})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/custodians", agentOperation{authz.FleetMetadataManage, routes.assignCustodian})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/directory", agentOperation{authz.FleetMetadataManage, routes.setDirectoryAssignment})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/notes", agentOperation{authz.FleetMetadataRead, routes.notes})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/notes/search", agentOperation{authz.FleetMetadataRead, routes.searchNotes})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/notes", agentOperation{authz.FleetMetadataManage, routes.createNote})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/notes/{noteId}/supersede", agentOperation{authz.FleetMetadataManage, routes.supersedeNote})
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/notes/{noteId}/redact", agentOperation{authz.FleetMetadataRedact, routes.redactNote})
	routes.mountDirectoryUsers(router)
	routes.mountNativeMetadata(router)
	return nil
}

type deviceMetadataRoutes struct {
	config  DeviceMetadataRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes deviceMetadataRoutes) custodians(writer http.ResponseWriter, request *http.Request) {
	input, ok := routes.pageInput(request, false)
	if !ok {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	session, deviceID, ok := routes.getSessionAndDevice(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ListCustodians(request.Context(), session, deviceID, input)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

func (routes deviceMetadataRoutes) notes(writer http.ResponseWriter, request *http.Request) {
	input, ok := routes.pageInput(request, false)
	if !ok {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	session, deviceID, ok := routes.getSessionAndDevice(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ListNotes(request.Context(), session, deviceID, input)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

type noteSearchRequest struct {
	Search string `json:"search"`
	Cursor string `json:"cursor,omitempty"`
}

func (routes deviceMetadataRoutes) searchNotes(writer http.ResponseWriter, request *http.Request) {
	if !routes.validSearchRequest(request) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	var search noteSearchRequest
	if !routes.decode(request, &search) || !validMetadataSearch(search.Search, routes.config.Limits.CursorUTF8Bytes) || (search.Cursor != "" && !validMetadataSearch(search.Cursor, routes.config.Limits.CursorUTF8Bytes)) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ListNotes(request.Context(), session, deviceID, devicemeta.PageInput{Search: search.Search, Cursor: search.Cursor})
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

func (routes deviceMetadataRoutes) assignCustodian(writer http.ResponseWriter, request *http.Request) {
	var input devicemeta.CustodianInput
	routes.mutate(writer, request, func(session auth.Session, deviceID, _ string, key string) (devicemeta.MutationReceipt, error) {
		if !routes.decode(request, &input) {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		return routes.config.Service.AssignCustodian(request.Context(), session, deviceID, key, input)
	})
}

func (routes deviceMetadataRoutes) setDirectoryAssignment(writer http.ResponseWriter, request *http.Request) {
	var input devicemeta.DirectoryInput
	routes.mutate(writer, request, func(session auth.Session, deviceID, _ string, key string) (devicemeta.MutationReceipt, error) {
		if !routes.decode(request, &input) {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		return routes.config.Service.SetDirectoryAssignment(request.Context(), session, deviceID, key, input)
	})
}

func (routes deviceMetadataRoutes) createNote(writer http.ResponseWriter, request *http.Request) {
	var input devicemeta.NoteCreateInput
	routes.mutate(writer, request, func(session auth.Session, deviceID, _ string, key string) (devicemeta.MutationReceipt, error) {
		if !routes.decode(request, &input) {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		return routes.config.Service.CreateNote(request.Context(), session, deviceID, key, input)
	})
}

func (routes deviceMetadataRoutes) supersedeNote(writer http.ResponseWriter, request *http.Request) {
	var input devicemeta.NoteSupersedeInput
	routes.mutate(writer, request, func(session auth.Session, deviceID, noteID, key string) (devicemeta.MutationReceipt, error) {
		if !routes.decode(request, &input) {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		return routes.config.Service.SupersedeNote(request.Context(), session, deviceID, noteID, key, input)
	})
}

func (routes deviceMetadataRoutes) redactNote(writer http.ResponseWriter, request *http.Request) {
	routes.mutate(writer, request, func(session auth.Session, deviceID, noteID, key string) (devicemeta.MutationReceipt, error) {
		if !emptyBody(request) {
			return devicemeta.MutationReceipt{}, devicemeta.ErrInvalidInput
		}
		return routes.config.Service.RedactNote(request.Context(), session, deviceID, noteID, key)
	})
}

func (routes deviceMetadataRoutes) mutate(writer http.ResponseWriter, request *http.Request, operation func(auth.Session, string, string, string) (devicemeta.MutationReceipt, error)) {
	if !routes.validMutation(request) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	noteID := chi.URLParam(request, "noteId")
	if !canonicalid.Valid(deviceID) || (noteID != "" && !canonicalid.Valid(noteID)) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	receipt, err := operation(session, deviceID, noteID, key)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	if receipt.DeviceID != deviceID || receipt.Action == "" || !canonicalid.Valid(receipt.SubjectID) || receipt.RecordedAt.IsZero() {
		routes.failure(writer, http.StatusServiceUnavailable)
		return
	}
	routes.json(writer, http.StatusOK, receipt)
}

func (routes deviceMetadataRoutes) getSessionAndDevice(writer http.ResponseWriter, request *http.Request) (auth.Session, string, bool) {
	if !routes.validGET(request) {
		routes.failure(writer, http.StatusBadRequest)
		return auth.Session{}, "", false
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		routes.failure(writer, http.StatusBadRequest)
		return auth.Session{}, "", false
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, deviceID, ok
}

func (routes deviceMetadataRoutes) pageInput(request *http.Request, searchAllowed bool) (devicemeta.PageInput, bool) {
	input := devicemeta.PageInput{}
	for name, values := range request.URL.Query() {
		if len(values) != 1 || !utf8.ValidString(values[0]) || strings.ContainsRune(values[0], '\x00') || uint64(len([]byte(values[0]))) > routes.config.Limits.CursorUTF8Bytes {
			return devicemeta.PageInput{}, false
		}
		switch name {
		case "cursor":
			if values[0] == "" {
				return devicemeta.PageInput{}, false
			}
			input.Cursor = values[0]
		case "search":
			if !searchAllowed {
				return devicemeta.PageInput{}, false
			}
			input.Search = values[0]
		default:
			return devicemeta.PageInput{}, false
		}
	}
	return input, true
}

func (routes deviceMetadataRoutes) validGET(request *http.Request) bool {
	if request.Method != http.MethodGet || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

func (routes deviceMetadataRoutes) validMutation(request *http.Request) bool {
	return request.Method == http.MethodPost && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") &&
		!headerPresent(request, "Content-Encoding") && (chi.URLParam(request, "noteId") != "" || exactSingletonHeader(request, "Content-Type", "application/json"))
}

func (routes deviceMetadataRoutes) validSearchRequest(request *http.Request) bool {
	return request.Method == http.MethodPost && exactSingletonHeader(request, "Content-Type", "application/json") && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && request.URL.RawQuery == ""
}

func (routes deviceMetadataRoutes) decode(request *http.Request, target any) bool {
	if request.Body == nil || request.Body == http.NoBody || request.ContentLength > int64(routes.config.Limits.ResponseBytes) { // #nosec G115 -- route construction bounds ResponseBytes below MaxInt64.
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.Limits.ResponseBytes)+1)) // #nosec G115 -- route construction bounds ResponseBytes below MaxInt64.
	if err != nil || uint64(len(raw)) > routes.config.Limits.ResponseBytes {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(&struct{}{}) == io.EOF
}

func validMetadataSearch(value string, maximum uint64) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len([]byte(value))) <= maximum
}

func (routes deviceMetadataRoutes) serviceFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, devicemeta.ErrInvalidInput):
		routes.failure(writer, http.StatusBadRequest)
	case errors.Is(err, devicemeta.ErrForbidden):
		routes.failure(writer, http.StatusForbidden)
	case errors.Is(err, devicemeta.ErrNotFound):
		routes.failure(writer, http.StatusNotFound)
	case errors.Is(err, devicemeta.ErrConflict):
		routes.failure(writer, http.StatusConflict)
	case errors.Is(err, devicemeta.ErrPayloadTooLarge):
		routes.failure(writer, http.StatusRequestEntityTooLarge)
	case errors.Is(err, devicemeta.ErrUnresolved):
		routes.failure(writer, http.StatusUnprocessableEntity)
	default:
		routes.failure(writer, http.StatusServiceUnavailable)
	}
}

func (routes deviceMetadataRoutes) json(writer http.ResponseWriter, status int, value any) {
	var document bytes.Buffer
	encoder := json.NewEncoder(&document)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil || uint64(document.Len()) > routes.config.Limits.ResponseBytes { // #nosec G115 -- bytes.Buffer.Len is nonnegative.
		routes.failure(writer, http.StatusServiceUnavailable)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(document.Bytes())
}

func (routes deviceMetadataRoutes) failure(writer http.ResponseWriter, status int) {
	cause := "unavailable"
	switch status {
	case http.StatusBadRequest:
		cause = "invalid-request"
	case http.StatusUnauthorized, http.StatusForbidden:
		cause = "forbidden"
	case http.StatusNotFound:
		cause = "not-found"
	case http.StatusConflict:
		cause = "conflict"
	case http.StatusRequestEntityTooLarge:
		cause = "payload-too-large"
	case http.StatusUnprocessableEntity:
		cause = "unresolved"
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	requestID := ensureRequestID(writer)
	value := addFailureMetadata(status, requestID, map[string]string{"error": "device-metadata-" + cause})
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
