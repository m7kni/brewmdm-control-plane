package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// This is not a FleetRead document expansion. The broad collection stays
// payload-free; its pool supplies the exact installation for native Owner read.
func (routes mdmDeclarationsReadRoutes) document(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !emptyBody(r) || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	// The service re-resolves and locks fresh native Owner authority inside the
	// SAME transaction that reads the current revision. No role/capability hint,
	// collection authorization or preliminary gate substitutes for that check.
	reader := declarative.NewProductivityDocumentReader(routes.config.Pool)
	document, err := reader.ReadProductivityDocument(r.Context(), session, chi.URLParam(r, "declarationId"))
	if err != nil {
		var blocked declarative.DocumentBlockReason
		switch {
		case errors.Is(err, declarative.ErrOperatorForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, declarative.ErrOperatorInvalidRequest):
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
		case errors.As(err, &blocked):
			writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "reason": string(blocked)})
		case errors.Is(err, declarative.ErrOperatorConflict):
			writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		default:
			writeFailure(w, FailureSet{Dependency: errors.New("MDM declaration document unavailable")})
		}
		return
	}
	body, err := json.Marshal(document)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}
