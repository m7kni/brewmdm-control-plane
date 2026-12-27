package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
)

// IntuneSettingsService is the non-secret read and administrative mutation seam.
type IntuneSettingsService interface {
	View(context.Context, auth.Session) (externaldevicemetadatadb.ConnectionView, error)
	Update(context.Context, auth.Session, externaldevicemetadatadb.ConnectionMutation) (externaldevicemetadatadb.ConnectionView, error)
}

func (routes runtimeSettingsRoutes) readIntune(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Intune.View(request.Context(), session)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	runtimeSettingsJSON(writer, http.StatusOK, view)
}

func (routes runtimeSettingsRoutes) updateIntune(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || len(request.URL.Query()) != 0 || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, runtimeSettingsBodyBytes))
	decoder.DisallowUnknownFields()
	var change externaldevicemetadatadb.ConnectionMutation
	if decoder.Decode(&change) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	view, err := routes.config.Intune.Update(request.Context(), session, change)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	runtimeSettingsJSON(writer, http.StatusOK, view)
}
