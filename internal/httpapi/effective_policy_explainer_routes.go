package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

// EffectivePolicyExplainer is the owner-authorized policy explanation read.
type EffectivePolicyExplainer interface {
	ExplainForOwner(context.Context, auth.Session, string) (policy.EffectivePolicyExplanation, error)
}

type EffectivePolicyExplainerRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Explainer      EffectivePolicyExplainer
	ExpectedOrigin string
	ResponseBytes  uint64
}

func MountEffectivePolicyExplainerRoutes(router chi.Router, config EffectivePolicyExplainerRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Explainer == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete effective-policy explainer route dependencies are required")
	}
	routes := effectivePolicyExplainerRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/effective-policy", readScoped(apitoken.PolicyRead, routes.explain, routes.explainScoped))
	return nil
}

type effectivePolicyExplainerRoutes struct {
	config  EffectivePolicyExplainerRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes effectivePolicyExplainerRoutes) explain(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Explainer.ExplainForOwner(request.Context(), session, deviceID)
	if err != nil {
		writePolicyExplainFailure(writer, err)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(encoded, '\n'))
}

func writePolicyExplainFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrPolicyNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, policy.ErrPolicyUnauthorized):
		writeFailure(writer, FailureSet{Authorization: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func (routes effectivePolicyExplainerRoutes) validGET(request *http.Request) bool {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}
