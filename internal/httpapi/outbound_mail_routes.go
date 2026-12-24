package httpapi

import (
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/email"
)

const outboundMailPath = "/api/v1/settings/outbound-mail"

func (routes runtimeSettingsRoutes) readOutboundMail(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) || !emptyBody(request) {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.OutboundMail.Read(request.Context(), session)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes runtimeSettingsRoutes) saveOutboundMail(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ExpectedRevision *int64                 `json:"expectedRevision"`
		Connection       *email.ConnectionInput `json:"connection"`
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
	view, err := routes.config.OutboundMail.Save(request.Context(), session, *body.ExpectedRevision, body.Connection)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes runtimeSettingsRoutes) testOutboundMail(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		ExpectedRevision *int64 `json:"expectedRevision"`
		Recipient        string `json:"recipient"`
	}
	decoder := notificationRoutes{browser: routes.browser}
	session, ok := decoder.decode(writer, request, &body, "expectedRevision", "recipient")
	if !ok {
		return
	}
	if body.ExpectedRevision == nil || *body.ExpectedRevision < 1 {
		runtimeSettingsError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	view, err := routes.config.OutboundMail.Test(request.Context(), session, *body.ExpectedRevision, body.Recipient)
	if err != nil {
		runtimeSettingsServiceError(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}
