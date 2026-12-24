package httpapi

import (
	"context"
	"net/http"
	"net/url"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

type mdmEnrolmentRebindRefusalReader interface {
	RebindRefusals(context.Context, auth.Session, string, adminapi.Limits) (deviceread.EnrolmentRebindRefusalPage, error)
}

func (routes mdmDeviceRoutes) enrolmentRebindRefusals(w http.ResponseWriter, r *http.Request) {
	cursor, valid := routes.rebindRefusalQuery(r)
	if !valid {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	reader, ok := routes.config.Service.(mdmEnrolmentRebindRefusalReader)
	if !ok {
		routes.failure(w, deviceread.ErrUnavailable)
		return
	}
	page, err := reader.RebindRefusals(r.Context(), session, cursor, routes.config.Limits)
	if err != nil {
		routes.failure(w, err)
		return
	}
	routes.writeJSON(w, page)
}

func (routes mdmDeviceRoutes) rebindRefusalQuery(r *http.Request) (string, bool) {
	if r == nil || r.URL.ForceQuery {
		return "", false
	}
	clone := r.Clone(r.Context())
	u := *r.URL
	u.RawQuery = ""
	clone.URL = &u
	if !routes.validGET(clone) {
		return "", false
	}
	if r.URL.RawQuery == "" {
		return "", true
	}
	if uint64(len(r.URL.RawQuery)) > 3*routes.config.Limits.CursorUTF8Bytes+uint64(len("cursor=")) {
		return "", false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["cursor"]) != 1 {
		return "", false
	}
	cursor := values.Get("cursor")
	return cursor, uint64(len(cursor)) <= routes.config.Limits.CursorUTF8Bytes && deviceread.ValidRebindRefusalCursor(cursor)
}
