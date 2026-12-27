package httpapi

import (
	"context"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

func (routes mdmDeviceRoutes) commandHistory(writer http.ResponseWriter, request *http.Request) {
	id := chi.URLParam(request, "enrolmentId")
	cursor, commandUUID, valid := routes.commandHistoryQuery(request)
	if !valid || !canonicalid.Valid(id) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(interface {
		CommandHistory(context.Context, auth.Session, string, string, string, adminapi.Limits) (deviceread.CommandHistoryPage, error)
	})
	if !ok {
		routes.failure(writer, deviceread.ErrUnavailable)
		return
	}
	result, err := service.CommandHistory(request.Context(), session, id, cursor, commandUUID, routes.config.Limits)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, result)
}

func (routes mdmDeviceRoutes) commandHistoryQuery(request *http.Request) (cursor, commandUUID string, valid bool) {
	if request.URL.ForceQuery || uint64(len(request.URL.RawQuery)) > routes.config.Limits.CursorUTF8Bytes {
		return "", "", false
	}
	copyRequest := request.Clone(request.Context())
	copyRequest.URL.RawQuery = ""
	if !routes.validGET(copyRequest) {
		return "", "", false
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(query) > 1 {
		return "", "", false
	}
	for key, values := range query {
		if len(values) != 1 || !canonicalid.Valid(values[0]) {
			return "", "", false
		}
		switch key {
		case "cursor":
			cursor = values[0]
		case "commandUuid":
			commandUUID = values[0]
		default:
			return "", "", false
		}
	}
	return cursor, commandUUID, true
}
