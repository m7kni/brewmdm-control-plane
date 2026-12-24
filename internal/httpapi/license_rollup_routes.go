package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
)

type LicenseRollupReads interface {
	Licenses(context.Context, auth.Session) (packagerollup.LicensePage, error)
}
type LicenseRollupRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reads          LicenseRollupReads
	ExpectedOrigin string
	ResponseBytes  uint64
}

func MountLicenseRollupRoutes(router chi.Router, config LicenseRollupRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete licence rollup route dependencies are required")
	}
	routes := licenseRollupRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/inventory/homebrew/licence-rollups", agentOperation{authz.FleetRead, routes.list})
	return nil
}

type licenseRollupRoutes struct {
	config  LicenseRollupRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes licenseRollupRoutes) list(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) != 0 || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Reads.Licenses(r.Context(), session)
	if err != nil {
		if errors.Is(err, packagerollup.ErrForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
		} else if errors.Is(err, packagerollup.ErrInvalidInput) {
			writeFailure(w, FailureSet{Schema: err})
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(result) != nil || uint64(encoded.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(w, FailureSet{Dependency: packagerollup.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded.Bytes())
}
