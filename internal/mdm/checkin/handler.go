// Package checkin implements the fail-closed Apple MDM check-in transport.
package checkin

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated MDM request")
	ErrUnsupported     = errors.New("unsupported MDM check-in message")
)

// SignatureVerifier deliberately mirrors only the existing MDM signature
// boundary. Authentication errors are always HTTP 400, never 401.
type SignatureVerifier interface {
	VerifyRequest(*http.Request, []byte) (*x509.Certificate, error)
}

// HandlerConfig keeps storage and future DDM implementation behind narrow
// interfaces. No NanoMDM HTTP or storage layer is imported into production.
type HandlerConfig struct {
	Verifier SignatureVerifier
	Service  any
	Capture  *capture.Capture
}

type handler struct {
	verifier SignatureVerifier
	service  any
	capture  *capture.Capture
}

func NewHandler(config HandlerConfig) http.Handler {
	return &handler{verifier: config.Verifier, service: config.Service, capture: config.Capture}
}

func (handler *handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	ctx, end := obs.StartStep(request.Context(), obs.SurfaceMDMCheckin, obs.StepDeviceCheckin)
	defer end()
	request = request.WithContext(ctx)
	if request.Method != http.MethodPut || request.URL.Path != mdmboundary.CheckInPath || request.URL.RawQuery != "" || handler.verifier == nil || handler.service == nil {
		recordCheckinRefusal(ctx, obs.CauseCheckinAdmissionRefused, http.StatusBadRequest)
		badRequest(writer)
		return
	}
	maximumBytes := checkinlimits.MaximumMessageBytes()
	body, err := io.ReadAll(io.LimitReader(request.Body, int64(maximumBytes)+1))
	if err != nil || len(body) > maximumBytes {
		var overLimit *http.MaxBytesError
		tooLarge := len(body) > maximumBytes || errors.As(err, &overLimit)
		var enrolment uuid.UUID
		if tooLarge && request.TLS != nil && len(request.TLS.VerifiedChains) > 0 && len(request.TLS.VerifiedChains[0]) > 0 {
			// The signature needs the entire body. Only an independently
			// verified TLS client can identify the sender at this point.
			if resolver, ok := handler.service.(interface {
				enrolmentForVerifiedClient(context.Context, *x509.Certificate) uuid.UUID
			}); ok {
				enrolment = resolver.enrolmentForVerifiedClient(ctx, request.TLS.VerifiedChains[0][0])
			}
		}
		obs.RecordCheckinBodyRefusal(ctx, obs.CauseCheckinBodyRefused, tooLarge, enrolment)
		badRequest(writer)
		return
	}
	certificate, err := handler.verifier.VerifyRequest(request, body)
	if err != nil {
		if !errors.Is(err, mdmboundary.ErrInvalidMDMSignature) && !errors.Is(err, ErrUnauthenticated) {
			recordCheckinRefusal(ctx, obs.CauseCheckinSignatureUnavailable, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		cause := obs.CauseCheckinSignatureRefused
		if len(request.Header.Values("Mdm-Signature")) == 0 {
			cause = obs.CauseCheckinSignatureMissing
		}
		recordCheckinRefusal(ctx, cause, http.StatusBadRequest)
		observeCheckinPolicy(request.Context(), nil, "signature-refused")
		badRequest(writer)
		return
	}
	message, err := decodeCheckin(body)
	if err != nil {
		recordCheckinRefusal(ctx, obs.CauseCheckinDecodeRefused, http.StatusBadRequest)
		observeCheckinPolicy(request.Context(), nil, "decode-refused")
		badRequest(writer)
		return
	}
	observeCheckinMessage(ctx, message)
	login, isUserLogin := message.(*mdm.UserAuthenticate)
	if isUserLogin {
		mdmboundary.IgnoreCheckInOutcome(request)
		channel, err := mdmboundary.ResolveEnrolmentChannel(&login.Enrollment)
		if err != nil || channel.Type != "user" || login.DigestResponse != "" {
			recordCheckinRefusal(ctx, obs.CauseCheckinDecodeRefused, http.StatusBadRequest)
			badRequest(writer)
			return
		}
	}
	if token, ok := message.(*mdm.GetToken); ok {
		writer.Header().Set("Cache-Control", "no-store")
		if err := token.Validate(); err != nil {
			recordCheckinRefusal(ctx, obs.CauseCheckinDecodeRefused, http.StatusBadRequest)
			observeCheckinPolicy(request.Context(), token, "decode-refused")
			badRequest(writer)
			return
		}
	}
	var declarationFetch *declarationAdmission
	authenticate, isAuthenticate := message.(*mdm.Authenticate)
	if isAuthenticate {
		// The core presence/duplicate guard must see the ORIGINAL signed bytes,
		// not NanoMDM's decoded fields or a re-marshalled identity.
		authenticate.Raw = append([]byte(nil), body...)
		defer clear(authenticate.Raw)
		if _, supported := handler.service.(interface {
			AuthenticateWithCertificate(context.Context, *x509.Certificate, *mdm.Authenticate) error
		}); !supported {
			recordCheckinRefusal(ctx, obs.CauseCheckinServiceUnsupported, http.StatusBadRequest)
			badRequest(writer)
			return
		}
	} else {
		authorizer, supported := handler.service.(interface {
			AuthorizeCertificate(context.Context, *x509.Certificate, *mdm.Enrollment) error
		})
		if !supported {
			recordCheckinRefusal(ctx, obs.CauseCheckinServiceUnsupported, http.StatusBadRequest)
			badRequest(writer)
			return
		}
		authorize := authorizer.AuthorizeCertificate
		switch checkin := message.(type) {
		case *mdm.TokenUpdate:
			if initial, ok := handler.service.(interface {
				AuthorizeTokenUpdate(context.Context, *x509.Certificate, *mdm.Enrollment) error
			}); ok {
				authorize = initial.AuthorizeTokenUpdate
			}
		case *mdm.SetBootstrapToken:
			if initial, ok := handler.service.(interface {
				AuthorizeSetBootstrapToken(context.Context, *x509.Certificate, *mdm.Enrollment) error
			}); ok {
				authorize = initial.AuthorizeSetBootstrapToken
			}
		case *mdm.DeclarativeManagement:
			if service, ok := handler.service.(interface {
				authorizeConfigurationFetch(context.Context, *x509.Certificate, *mdm.Enrollment) (declarationAdmission, error)
			}); ok && strings.HasPrefix(checkin.Endpoint, "declaration/") {
				admission, admitErr := service.authorizeConfigurationFetch(request.Context(), certificate, &checkin.Enrollment)
				authorize = func(context.Context, *x509.Certificate, *mdm.Enrollment) error { return admitErr }
				if admitErr == nil {
					declarationFetch = &admission
					request = request.WithContext(context.WithValue(request.Context(), declarationAdmissionKey{}, declarationFetch))
				}
			}
		}
		if err := authorize(request.Context(), certificate, enrolmentFor(message)); err != nil {
			if errors.Is(err, ErrUnauthenticated) {
				recordCheckinRefusal(ctx, obs.CauseCheckinAuthorizationRefused, http.StatusBadRequest)
				observeCheckinPolicy(request.Context(), message, "authorization-refused")
				badRequest(writer)
			} else {
				recordCheckinRefusal(ctx, obs.CauseCheckinAuthorizationUnavailable, http.StatusServiceUnavailable)
				observeCheckinPolicy(request.Context(), message, "unavailable")
				writer.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
	}
	if isUserLogin {
		// Decline network user management for this login session. An empty
		// DigestChallenge would instead invite a user connection without a token.
		writer.WriteHeader(http.StatusGone)
		return
	}
	// Only the certificate-bound Watch service can return GetToken data.
	if token, ok := message.(*mdm.GetToken); ok {
		_, watchService := handler.service.(watchPairingTokenServiceHandler)
		if token.TokenServiceType != watchPairingTokenService || !watchService {
			mdmboundary.IgnoreCheckInOutcome(request)
			recordCheckinRefusal(ctx, obs.CauseCheckinPolicyRefused, http.StatusBadRequest)
			observeCheckinPolicy(request.Context(), message, "policy-refused")
			badRequest(writer)
			return
		}
	}
	var response []byte
	var contentType string
	if isAuthenticate {
		authenticator := handler.service.(interface {
			AuthenticateWithCertificate(context.Context, *x509.Certificate, *mdm.Authenticate) error
		})
		if committed, ok := handler.service.(interface {
			AuthenticateWithCertificateOutcome(context.Context, *x509.Certificate, *mdm.Authenticate) (mdmboundary.AuthenticateOutcome, error)
		}); ok {
			var outcome mdmboundary.AuthenticateOutcome
			outcome, err = committed.AuthenticateWithCertificateOutcome(request.Context(), certificate, authenticate)
			if err == nil {
				handler.capture.ObserveAuthenticate(request.Context(), outcome, body)
			}
		} else {
			err = authenticator.AuthenticateWithCertificate(request.Context(), certificate, authenticate)
		}
	} else {
		response, contentType, err = dispatch(request.Context(), handler.service, certificate, message)
	}
	// Both secret-bearing response forms are disposable after transport.
	defer clear(response)
	if err != nil {
		if _, isDeclarative := message.(*mdm.DeclarativeManagement); isDeclarative {
			if errors.Is(err, declarative.ErrDeclarationNotFound) {
				mdmboundary.IgnoreCheckInOutcome(request)
				recordCheckinRefusal(ctx, obs.CauseCheckinDeclarationNotFound, http.StatusNotFound)
				writer.WriteHeader(http.StatusNotFound)
			} else {
				recordCheckinRefusal(ctx, obs.CauseCheckinDeclarativeUnavailable, http.StatusServiceUnavailable)
				writer.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		if errors.Is(err, ErrChannelRebindRefused) {
			recordCheckinRefusal(ctx, obs.CauseCheckinChannelRebindRefused, http.StatusBadRequest)
			observeCheckinPolicy(request.Context(), message, "foreign-lineage-held-channel")
			badRequest(writer)
			return
		}
		if errors.Is(err, ErrUnauthenticated) {
			if _, isGetToken := message.(*mdm.GetToken); isGetToken {
				mdmboundary.IgnoreCheckInOutcome(request)
			}
			recordCheckinRefusal(ctx, obs.CauseCheckinServiceUnauthenticated, http.StatusBadRequest)
			badRequest(writer)
			return
		}
		if errors.Is(err, errADEUserTokenAuthorizationUnavailable) || errors.Is(err, mdmboundary.ErrEnrolmentFenceUnavailable) {
			// A failed entry fence cannot acknowledge TokenUpdate or CheckOut.
			recordCheckinRefusal(ctx, obs.CauseCheckinAuthorizationUnavailable, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if _, isGetToken := message.(*mdm.GetToken); isGetToken {
			recordCheckinRefusal(ctx, obs.CauseCheckinAuthorizationUnavailable, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, isRTS := message.(*ReturnToServiceRequest)
		if isAuthenticate || isRTS {
			// Authenticate carries no cached device state. A retry is required
			// to establish the certificate association transactionally.
			cause := obs.CauseCheckinAuthenticateUnavailable
			if isRTS {
				cause = obs.CauseCheckinReturnToServiceUnavailable
			}
			recordCheckinRefusal(ctx, cause, http.StatusServiceUnavailable)
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// A device retries a 5xx and may replay a cached result. Preserve the
		// zero-byte success, but make the uncommitted service error visible.
		mdmboundary.IgnoreCheckInOutcome(request)
		recordCheckinRefusal(ctx, obs.CauseCheckinServiceDegraded, http.StatusOK)
		return
	}
	if len(response) != 0 {
		if contentType == "" {
			contentType = "application/x-apple-aspen-mdm"
		}
		writer.Header().Set("Content-Type", contentType)
		written, writeErr := writer.Write(response)
		if writeErr == nil && written == len(response) && declarationFetch != nil && declarationFetch.recordSent != nil {
			declarationFetch.recordSent(request.Context())
		}
	}
}

func enrolmentFor(message any) *mdm.Enrollment {
	switch value := message.(type) {
	case *mdm.UserAuthenticate:
		// The initial login precedes the user channel. Verify the parent device.
		return &mdm.Enrollment{UDID: value.UDID}
	case *ReturnToServiceRequest:
		return &mdm.Enrollment{UDID: value.UDID}
	case *mdm.TokenUpdate:
		return &value.Enrollment
	case *mdm.CheckOut:
		return &value.Enrollment
	case *mdm.SetBootstrapToken:
		return &value.Enrollment
	case *mdm.GetBootstrapToken:
		return &value.Enrollment
	case *mdm.GetToken:
		return &value.Enrollment
	case *mdm.DeclarativeManagement:
		return &value.Enrollment
	default:
		return nil
	}
}

func badRequest(writer http.ResponseWriter) { writer.WriteHeader(http.StatusBadRequest) }

// AuditedUnenrol is the only deliberately destructive MDM response. Callers
// must audit the operator-authorised unenrolment before invoking it.
func AuditedUnenrol(writer http.ResponseWriter) { writer.WriteHeader(http.StatusUnauthorized) }

func dispatch(ctx context.Context, service any, certificate *x509.Certificate, message any) ([]byte, string, error) {
	switch checkin := message.(type) {
	case *mdm.Authenticate:
		return nil, "", callAuthenticate(ctx, service, checkin)
	case *mdm.TokenUpdate:
		return nil, "", callTokenUpdate(ctx, service, certificate, checkin)
	case *mdm.CheckOut:
		return nil, "", callCheckOut(ctx, service, certificate, checkin)
	case *mdm.SetBootstrapToken:
		return nil, "", callSetBootstrapToken(ctx, service, certificate, checkin)
	case *mdm.GetBootstrapToken:
		token, err := callGetBootstrapToken(ctx, service, certificate, checkin)
		if err != nil || len(token) == 0 {
			return nil, "", err
		}
		defer clear(token)
		body, err := plist.Marshal(struct {
			BootstrapToken []byte `plist:"BootstrapToken"`
		}{BootstrapToken: token})
		return body, "", err
	case *ReturnToServiceRequest:
		if implementation, ok := service.(interface {
			ReturnToServiceWithCertificate(context.Context, *x509.Certificate, *ReturnToServiceRequest) ([]byte, error)
		}); ok {
			body, err := implementation.ReturnToServiceWithCertificate(ctx, certificate, checkin)
			if err == nil && len(body) == 0 {
				err = ErrUnsupported
			}
			return body, "", err
		}
		return nil, "", ErrUnsupported
	case *mdm.GetToken:
		if implementation, ok := service.(watchPairingTokenServiceHandler); ok && checkin.TokenServiceType == watchPairingTokenService {
			body, err := implementation.GetWatchPairingTokenWithCertificate(ctx, certificate, checkin)
			if err == nil && len(body) == 0 {
				err = ErrUnsupported
			}
			return body, "", err
		}
		return nil, "", ErrUnsupported
	case *mdm.DeclarativeManagement:
		return callDeclarativeManagement(ctx, service, certificate, checkin)
	default:
		return nil, "", ErrUnsupported
	}
}

func callAuthenticate(ctx context.Context, service any, message *mdm.Authenticate) error {
	if implementation, ok := service.(interface {
		Authenticate(context.Context, *mdm.Authenticate) error
	}); ok {
		return implementation.Authenticate(ctx, message)
	}
	return ErrUnsupported
}

func callTokenUpdate(ctx context.Context, service any, certificate *x509.Certificate, message *mdm.TokenUpdate) error {
	if implementation, ok := service.(interface {
		TokenUpdateWithCertificate(context.Context, *x509.Certificate, *mdm.TokenUpdate) error
	}); ok {
		return implementation.TokenUpdateWithCertificate(ctx, certificate, message)
	}
	if implementation, ok := service.(interface {
		TokenUpdate(context.Context, *mdm.TokenUpdate) error
	}); ok {
		return implementation.TokenUpdate(ctx, message)
	}
	return ErrUnsupported
}

func callCheckOut(ctx context.Context, service any, certificate *x509.Certificate, message *mdm.CheckOut) error {
	if implementation, ok := service.(interface {
		CheckOutWithCertificate(context.Context, *x509.Certificate, *mdm.CheckOut) error
	}); ok {
		return implementation.CheckOutWithCertificate(ctx, certificate, message)
	}
	return ErrUnsupported
}

func callSetBootstrapToken(ctx context.Context, service any, certificate *x509.Certificate, message *mdm.SetBootstrapToken) error {
	if implementation, ok := service.(interface {
		SetBootstrapTokenWithCertificate(context.Context, *x509.Certificate, *mdm.SetBootstrapToken) error
	}); ok {
		return implementation.SetBootstrapTokenWithCertificate(ctx, certificate, message)
	}
	if implementation, ok := service.(interface {
		SetBootstrapToken(context.Context, *mdm.SetBootstrapToken) error
	}); ok {
		return implementation.SetBootstrapToken(ctx, message)
	}
	return ErrUnsupported
}

func callGetBootstrapToken(ctx context.Context, service any, certificate *x509.Certificate, message *mdm.GetBootstrapToken) ([]byte, error) {
	if implementation, ok := service.(interface {
		GetBootstrapTokenWithCertificate(context.Context, *x509.Certificate, *mdm.GetBootstrapToken) ([]byte, error)
	}); ok {
		return implementation.GetBootstrapTokenWithCertificate(ctx, certificate, message)
	}
	if implementation, ok := service.(interface {
		GetBootstrapToken(context.Context, *mdm.GetBootstrapToken) ([]byte, error)
	}); ok {
		return implementation.GetBootstrapToken(ctx, message)
	}
	return nil, ErrUnsupported
}

func callDeclarativeManagement(ctx context.Context, service any, certificate *x509.Certificate, message *mdm.DeclarativeManagement) ([]byte, string, error) {
	if implementation, ok := service.(interface {
		DeclarativeManagementWithCertificate(context.Context, *x509.Certificate, *mdm.Enrollment, string, []byte) ([]byte, string, error)
	}); ok {
		return implementation.DeclarativeManagementWithCertificate(ctx, certificate, &message.Enrollment, message.Endpoint, message.Data)
	}
	return nil, "", ErrUnsupported
}

func recordCheckinRefusal(ctx context.Context, cause obs.Cause, status obs.StatusCode) {
	obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceMDMCheckin, Step: obs.StepDeviceCheckin, Cause: cause, Status: status})
}

func observeCheckinMessage(ctx context.Context, message any) {
	// Select from the decoded type, not an arbitrary device-supplied field.
	switch message.(type) {
	case *mdm.Authenticate:
		obs.ObserveCheckinMessage(ctx, "Authenticate")
	case *mdm.TokenUpdate:
		obs.ObserveCheckinMessage(ctx, "TokenUpdate")
	case *mdm.CheckOut:
		obs.ObserveCheckinMessage(ctx, "CheckOut")
	case *mdm.SetBootstrapToken:
		obs.ObserveCheckinMessage(ctx, "SetBootstrapToken")
	case *mdm.GetBootstrapToken:
		obs.ObserveCheckinMessage(ctx, "GetBootstrapToken")
	case *mdm.GetToken:
		obs.ObserveCheckinMessage(ctx, "GetToken")
	case *mdm.UserAuthenticate:
		obs.ObserveCheckinMessage(ctx, "UserAuthenticate")
	case *mdm.DeclarativeManagement:
		obs.ObserveCheckinMessage(ctx, "DeclarativeManagement")
	case *ReturnToServiceRequest:
		obs.ObserveCheckinMessage(ctx, "ReturnToService")
	}
}

// Closed dimensions only: no raw type strings, identifiers, token parameters,
// request bodies or signature headers. This exported counter is not audit.
func observeCheckinPolicy(ctx context.Context, message any, reason string) {
	switch reason {
	case "signature-refused", "decode-refused", "authorization-refused", "policy-refused", "unavailable", "foreign-lineage-held-channel":
	default:
		return
	}
	serviceName, channelName := "unknown", "unknown"
	if token, ok := message.(*mdm.GetToken); ok {
		switch token.TokenServiceType {
		case "com.apple.maid":
			serviceName = "maid"
		case watchPairingTokenService:
			serviceName = "watch"
		}
		channelName = "device"
		if token.UserID != "" || token.EnrollmentID != "" {
			channelName = "user"
		}
	}
	counter, err := otel.Meter("brewmdm-control-plane/mdm/checkin").Int64Counter("brewmdm.mdm.checkin.policy")
	if err == nil {
		counter.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason), attribute.String("service", serviceName), attribute.String("channel", channelName)))
	}
	obs.Logger(ctx).InfoContext(ctx, "MDM check-in policy", "reason", reason, "service", serviceName, "channel", channelName)
}
