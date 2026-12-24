package httpapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

const fleetCertificatesPath = "/api/v1/mdm/fleet-certificates"

// FleetCertificateRead returns the receipt-backed, masked fleet projection.
type FleetCertificateRead func(context.Context, auth.Session, deviceread.FleetCertificateFilter) (deviceread.FleetCertificatePage, error)

func (routes mdmDeviceRoutes) fleetCertificates(w http.ResponseWriter, r *http.Request) {
	transport := r.Clone(r.Context())
	transport.URL.RawQuery, transport.URL.ForceQuery = "", false
	raw := r.URL.RawQuery
	maxCursorBytes := routes.config.Limits.CursorUTF8Bytes
	// Allow percent-encoding at the same budget as the enrolment list. All
	// four decoded fields are bounded and the keys form a closed set.
	if !routes.validGET(transport) || uint64(len(raw)) > 3*4*maxCursorBytes+uint64(len("state=&issuer=&profile=&cursor=")) ||
		strings.HasPrefix(raw, "&") || strings.HasSuffix(raw, "&") || strings.Contains(raw, "&&") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	values, ok := closedQuery(r, nil, "state", "issuer", "profile", "cursor")
	filter := deviceread.FleetCertificateFilter{
		State: values.Get("state"), Issuer: values.Get("issuer"), Profile: values.Get("profile"), Cursor: values.Get("cursor"),
	}
	if !ok || !filter.Valid(routes.config.Limits) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := routes.config.FleetCertificates(r.Context(), session, filter)
	if err != nil {
		routes.failure(w, err)
		return
	}
	routes.writeJSON(w, page)
}
