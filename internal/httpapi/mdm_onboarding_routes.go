package httpapi

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

// MDMPushOnboardingService is composed with the existing fresh-owner authority.
// Its production binding must establish structural fresh native Owner authority
// and complete the database transition in that same PostgreSQL transaction.
type MDMPushOnboardingService interface {
	Status(context.Context, auth.Session) (onboarding.Status, error)
	Start(context.Context, auth.Session, string) (onboarding.StartResult, error)
	Import(context.Context, auth.Session, string, []byte, string) error
	Recover(context.Context, auth.Session) (onboarding.StartResult, error)
}

type MDMPushOnboardingRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMPushOnboardingService
	ExpectedOrigin string
	Readiness      func(context.Context, onboarding.Status) onboarding.Readiness
}

func MountMDMPushOnboardingRoutes(router chi.Router, config MDMPushOnboardingRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM push onboarding routes require owner browser dependencies")
	}
	routes := mdmPushOnboardingRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/mdm/onboarding/status", agentOperation{authz.OperationsRead, routes.status})
	router.Post("/api/v1/mdm/onboarding/start", routes.start)
	router.Post("/api/v1/mdm/onboarding/recover", routes.recover)
	router.Post("/api/v1/mdm/onboarding/{id}/certificate", routes.importCertificate)
	return nil
}

type mdmPushOnboardingRoutes struct {
	config  MDMPushOnboardingRoutesConfig
	browser ownerEnrollmentRoutes
}

var mdmPushStartSchema = emptyObject
var mdmPushImportSchema = strictObject{fields: map[string]strictRule{"certificate": {kind: strictString}, "accountHint": {kind: strictString}}, required: required("certificate", "accountHint")}

func (routes mdmPushOnboardingRoutes) status(writer http.ResponseWriter, request *http.Request) {
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) || request.URL.RawQuery != "" || request.URL.ForceQuery || request.ContentLength != 0 || len(request.TransferEncoding) != 0 || !emptyBody(request) || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Status(request.Context(), session)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	if routes.config.Readiness != nil {
		readiness := routes.config.Readiness(request.Context(), result)
		result.Readiness = &readiness
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPushOnboardingRoutes) start(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmPushStartSchema); !ok {
		return
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !adminapi.MDMIdempotencyKeyLongEnough(len(key)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Start(request.Context(), session, key)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	if result.ID.String() == "00000000-0000-0000-0000-000000000000" || len(result.SignedRequest) == 0 || len(result.SignedRequest) > onboarding.MaxSignedRequestBytes {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]string{"id": result.ID.String(), "signedRequest": string(result.SignedRequest)})
}

func (routes mdmPushOnboardingRoutes) recover(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmPushStartSchema); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Recover(request.Context(), session)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	if result.ID.String() == "00000000-0000-0000-0000-000000000000" || len(result.SignedRequest) == 0 || len(result.SignedRequest) > onboarding.MaxSignedRequestBytes {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]string{"id": result.ID.String(), "signedRequest": string(result.SignedRequest)})
}

func (routes mdmPushOnboardingRoutes) importCertificate(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPushImportSchema)
	if !ok {
		return
	}
	id := chi.URLParam(request, "id")
	certificate, certificateOK := decodeJSONString(fields["certificate"])
	hint, hintOK := decodeJSONString(fields["accountHint"])
	if !canonicalid.Valid(id) || !certificateOK || !hintOK || len(certificate) > onboarding.MaxCSRBytes*2 || strings.ContainsAny(certificate, "\r\n") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	certificateDER, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil || base64.StdEncoding.EncodeToString(certificateDER) != certificate || len(certificateDER) == 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.Import(request.Context(), session, id, certificateDER, hint); err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}
func (routes mdmPushOnboardingRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && exactSingletonHeader(request, "Content-Type", "application/json") && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}
func (routes mdmPushOnboardingRoutes) writeFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrOwnerEnrollmentForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, onboarding.ErrTopicChanged):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error":     "mdm-push-topic-changed",
			"cause":     "The returned certificate changes the recorded push topic.",
			"retryable": false,
		})
	case errors.Is(err, onboarding.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, onboarding.ErrInvalidSignedRequest):
		writeNoStoreJSON(writer, http.StatusServiceUnavailable, map[string]any{
			"error":     "mdm-push-signing-response-invalid",
			"cause":     "The signing service returned an invalid response. The pending request remains saved; repair the signing service, then use Recover to retry.",
			"retryable": false,
		})
	case errors.Is(err, onboarding.ErrSigningCredentialUnavailable):
		writeNoStoreJSON(writer, http.StatusServiceUnavailable, map[string]any{
			"error":     "mdm-push-signing-credential-unavailable",
			"cause":     "The instance's signing credential is missing, unreadable or invalid. The pending request remains saved; check the deployment credential, then use Recover to retry.",
			"retryable": false,
		})
	case errors.Is(err, onboarding.ErrSigningCredentialRefused):
		writeNoStoreJSON(writer, http.StatusServiceUnavailable, map[string]any{
			"error":     "mdm-push-signing-credential-refused",
			"cause":     "The signing service refused authorisation. Check the customer signing credential and that the service admits this instance's outbound address. The pending request remains saved; use Recover to retry.",
			"retryable": false,
		})
	case errors.Is(err, onboarding.ErrSigningUnavailable):
		writeNoStoreJSON(writer, http.StatusServiceUnavailable, map[string]any{
			"error":     "mdm-push-signing-unavailable",
			"cause":     "The signing service could not be reached or is temporarily unavailable. The pending request remains saved; check the signing URL and the server's outbound connection, then use Recover to retry.",
			"retryable": true,
		})
	case errors.Is(err, onboarding.ErrUnavailable):
		writeFailure(writer, FailureSet{Dependency: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
