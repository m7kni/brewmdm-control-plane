package httpapi

import (
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	accountbounds "github.com/m7kni/brewmdm-protocol/go/accountdriven"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
	"github.com/m7kni/brewmdm-protocol/go/endpointsecret"
	"github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/appsession"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

// publicBody is the largest honest body of a route that reads one before it
// has checked a credential. bytes is never below the handler's own limit,
// because a longer declared length is refused before the handler reads.
type publicBody struct {
	path string
	// prefix matches every route under path.
	prefix bool
	bytes  int64
	// ceiling, when set, is shorter than the sender would ever wait.
	ceiling time.Duration
	// progress ends a read that stops making progress, where the allowance
	// for the largest body is too long to hold for a sender that has stopped.
	progress bool
}

// gitHubDeliveryTimeout is how long GitHub waits for a delivery to be answered
// before it records it as failed.
const gitHubDeliveryTimeout = 10 * time.Second

func publicBodies() []publicBody {
	ingress := enrol.MaximumIngressRequestBytes()
	return []publicBody{
		{path: gitWebhookDeliveryPath, bytes: int64(fleetRouteBounds.RootBytes), ceiling: gitHubDeliveryTimeout}, // #nosec G115 -- the limits file rejects values at or above MaxInt64.
		{path: redeemMDMEnrolmentLinkPath, bytes: enrolmentlife.EnrolmentLinkLimits().RequestBytes},
		{path: "/agent/v1/enrollment/", prefix: true, bytes: int64(deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes)},
		{path: "/agent/v1/authentication/", prefix: true, bytes: int64(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)},
		// These decode the body before they look up the credential sent with it.
		{path: "/agent/v1/device-key-rotation/", prefix: true, bytes: int64(devicelifecycle.DeviceLifecycleV1RotationIngressBytes)},
		{path: "/agent/v1/homebrew-mirror-artefact-", prefix: true, bytes: int64(protocol.HomebrewMirrorArtefactAdmissionV1IngressBytes)},
		{path: "/api/v1/agent/endpoint-secrets", bytes: int64(endpointsecret.EndpointSecretV1OuterIngressBytes)},
		{path: "/api/v1/homebrew-mirror-materialisation-jobs/claim", bytes: mirrorMaterializationIngressBytes},
		{path: "/api/v1/homebrew-mirror-materialisations", bytes: mirrorMaterializationIngressBytes},
		{path: mirrormaterialization.MirrorPinsPath, bytes: mirrorMaterializationIngressBytes},
		// The session check and the change are one step, so both follow the body.
		{path: "/api/v1/session/logout", bytes: int64(browserauth.BrowserAuthOuterIngressBytes)},
		{path: "/api/v1/session/refresh", bytes: int64(browserauth.BrowserAuthOuterIngressBytes)},
		{path: "/api/v1/session/step-up/end", bytes: int64(browserauth.BrowserAuthOuterIngressBytes)},
		{path: appSessionPath, bytes: int64(appsession.LimitsV1().RequestMaxBytes)},
		{path: accountdriven.EnrollmentPath, bytes: int64(accountbounds.AccountDrivenV1RequestBodyBytes)},
		// The signature covers the body, so both read it before they know the
		// device. A command reply is large, and keeps the time a slow link needs.
		{path: mdm.CheckInPath, bytes: int64(checkinlimits.MaximumMessageBytes())},
		{path: mdm.ConnectPath, bytes: int64(inventory.ReplyReadBytes()), progress: true},
		{path: "/mdm/v1/ade/enroll", bytes: ingress},
		{path: enrol.WatchEnrollmentPath, bytes: ingress},
		{path: "/mdm/v1/scep", bytes: ingress},
		{path: servicecert.ServiceSCEPPath, bytes: ingress},
		{path: "/mdm/v1/acme/", prefix: true, bytes: ingress},
		{path: enrol.ServiceACMEPath, prefix: true, bytes: ingress},
	}
}

// publicBodyFor finds the public route a request names. GET and HEAD handlers
// read no body, so they match none.
func publicBodyFor(request *http.Request, public []publicBody) (publicBody, bool) {
	if request.Method == http.MethodGet || request.Method == http.MethodHead {
		return publicBody{}, false
	}
	for _, route := range public {
		if request.URL.Path == route.path || route.prefix && strings.HasPrefix(request.URL.Path, route.path) {
			return route, true
		}
	}
	return publicBody{}, false
}

// readAllowance is how long this request's body may take. A public route gets
// no longer than its largest honest body needs, and an undeclared length earns
// no more there than anywhere else. Every other route keeps the allowance its declared length earns.
func (limits BodyReadLimits) readAllowance(request *http.Request, public []publicBody) time.Duration {
	if request.Method == http.MethodGet || request.Method == http.MethodHead {
		return limits.allowance(0)
	}
	route, ok := publicBodyFor(request, public)
	if !ok {
		return limits.allowance(request.ContentLength)
	}
	allowed := limits.allowance(min(request.ContentLength, route.bytes))
	if request.ContentLength < 0 {
		allowed = min(allowed, limits.allowance(route.bytes))
	}
	if route.ceiling > 0 {
		allowed = min(allowed, route.ceiling)
	}
	return allowed
}

// oversizedBody stands in for a body whose declared length is above what its
// route accepts. Its first read fails as an over-long body does, so the handler
// answers in its own words without waiting for a byte.
type oversizedBody struct {
	io.ReadCloser
	controller *http.ResponseController
	limit      int64
}

func (body *oversizedBody) Read([]byte) (int, error) {
	return 0, &http.MaxBytesError{Limit: body.limit}
}

// Close expires the read deadline first, so net/http cannot wait to drain a
// remainder that may never come. It then closes the connection.
func (body *oversizedBody) Close() error {
	_ = body.controller.SetReadDeadline(time.Now())
	return body.ReadCloser.Close()
}

// Request rates for public routes. These are server bounds, held per process.
// A client address is counted only where the server can know it, which is when
// the direct peer is the client. Behind a proxy only the shared count applies.
const (
	publicRateWindowSeconds = 60
	publicRateAddresses     = 1024

	gitWebhookRatePerAddress = 60
	gitWebhookRateShared     = 300
	// One office address may enrol several hundred Macs at once.
	claimRatePerAddress = 600
	claimRateShared     = 1200
)

type publicRate struct{ address, shared *clientaddr.Limiter }

func newPublicRate(perAddress, shared int) publicRate {
	return publicRate{
		address: clientaddr.NewLimiter(perAddress, publicRateWindowSeconds, publicRateAddresses),
		shared:  clientaddr.NewLimiter(shared, publicRateWindowSeconds, 1),
	}
}

// admit counts one request. It answers 429 itself when a window is spent.
func (rate publicRate) admit(writer http.ResponseWriter, request *http.Request) bool {
	now := time.Now()
	wait, admitted := time.Duration(0), true
	if address, ok := trustedBearerSource(request.RemoteAddr); ok {
		wait, admitted = rate.address.Take(publicRateKey(address), now)
	}
	if admitted {
		wait, admitted = rate.shared.Take("", now)
	}
	if !admitted {
		writer.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		writeNoStoreJSON(writer, http.StatusTooManyRequests, map[string]string{"error": "rate-limited"})
	}
	return admitted
}

// publicRateKey groups IPv6 by the /64 one subscriber normally holds.
func publicRateKey(address netip.Addr) string { return clientaddr.Key(address) }
