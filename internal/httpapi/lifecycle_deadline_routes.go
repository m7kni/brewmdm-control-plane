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
	"github.com/m7kni/brewmdm-control-plane/internal/lifecycledeadline"
)

type LifecycleDeadlineReads interface {
	Report(context.Context, auth.Session) (lifecycledeadline.Report, error)
}
type LifecycleDeadlineRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reads          LifecycleDeadlineReads
	ExpectedOrigin string
	ResponseBytes  uint64
}

func MountLifecycleDeadlineRoutes(router chi.Router, config LifecycleDeadlineRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete lifecycle deadline route dependencies are required")
	}
	routes := lifecycleDeadlineRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/inventory/homebrew/lifecycle-deadlines", agentOperation{authz.FleetRead, routes.read})
	return nil
}

type lifecycleDeadlineRoutes struct {
	config  LifecycleDeadlineRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes lifecycleDeadlineRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Reads.Report(request.Context(), session)
	if err != nil {
		if errors.Is(err, lifecycledeadline.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(result) != nil || uint64(encoded.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(writer, FailureSet{Dependency: lifecycledeadline.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(encoded.Bytes())
}
