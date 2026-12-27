package httpapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

type MDMApplicationService interface {
	Create(context.Context, auth.Session, appinstall.Input) (appinstall.Delivery, error)
	CreateAgent(context.Context, auth.Session, appinstall.Input) (appinstall.AgentDelivery, error)
	ReadManifest(context.Context, string) (appinstall.ManifestResponse, error)
	ReadDeliveries(context.Context, auth.Session, uuid.UUID) (appinstall.Deliveries, error)
}
type MDMApplicationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMApplicationService
	ExpectedOrigin string
	ManifestBytes  uint64
}

func MountMDMApplicationRoutes(router chi.Router, config MDMApplicationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ManifestBytes == 0 || config.ManifestBytes > 1<<20 {
		return errors.New("MDM application routes require browser dependencies and a bounded manifest")
	}
	routes := mdmApplicationRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, "/api/v1/mdm/applications", agentOperation{authz.SoftwareManage, routes.create})
	router.Method(http.MethodPost, mdmApplicationAgentPath, agentOperation{authz.SoftwareManage, routes.createAgent})
	router.Get("/mdm/v1/applications/{manifestId}/manifest", routes.manifest)
	router.Method(http.MethodGet, mdmApplicationDeliveriesPath, agentOperation{authz.FleetRead, routes.deliveries})
	return nil
}

// mdmApplicationDeliveriesPath is the browser read of one enrolment's
// enterprise package deliveries: queued, device-acknowledged and
// inventory-verified as separate facts.
const mdmApplicationDeliveriesPath = "/api/v1/mdm/enrolments/{enrolmentId}/applications"

// mdmApplicationAgentPath is the explicit agent delivery operation. It shares the
// generic operation's body, browser contract and authority, but is a separate
// route: no package, bundle or URL on the generic route can select the agent path.
const mdmApplicationAgentPath = "/api/v1/mdm/applications/agent"

type mdmApplicationRoutes struct {
	config  MDMApplicationRoutesConfig
	browser ownerEnrollmentRoutes
}

var mdmApplicationSchema = strictObject{fields: map[string]strictRule{"enrolmentId": {kind: strictString}, "packageUrl": {kind: strictString}, "sha256": {kind: strictString}, "size": {kind: strictNumber}, "chunkSize": {kind: strictNumber}, "chunkSHA256s": {kind: strictStringArray}, "bundleIdentifier": {kind: strictString}, "expectedVersion": {kind: strictString}}, required: required("enrolmentId", "packageUrl", "sha256", "size", "chunkSize", "chunkSHA256s", "bundleIdentifier", "expectedVersion")}

func (routes mdmApplicationRoutes) create(writer http.ResponseWriter, request *http.Request) {
	routes.serveCreate(writer, request, func(ctx context.Context, session auth.Session, input appinstall.Input) (any, error) {
		return routes.config.Service.Create(ctx, session, input)
	})
}

// createAgent is the trusted operator's explicit assertion of agent purpose.
// The receipt records that purpose and the chosen route, never verified package
// identity or an installed agent.
func (routes mdmApplicationRoutes) createAgent(writer http.ResponseWriter, request *http.Request) {
	routes.serveCreate(writer, request, func(ctx context.Context, session auth.Session, input appinstall.Input) (any, error) {
		receipt, err := routes.config.Service.CreateAgent(ctx, session, input)
		if errors.Is(err, appinstall.ErrIdempotencyConflict) {
			return nil, errAgentDeliveryReplayConflict
		}
		return receipt, err
	})
}

func (routes mdmApplicationRoutes) serveCreate(writer http.ResponseWriter, request *http.Request, create func(context.Context, auth.Session, appinstall.Input) (any, error)) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmApplicationSchema)
	if !ok {
		return
	}
	input, ok := decodeApplication(fields)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	// Both delivery routes take the same optional Idempotency-Key. Absent, every
	// request queues; present, it must be one visible ASCII value in bounds.
	if headerPresent(request, "Idempotency-Key") {
		key, valid := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !valid || !appinstall.ValidIdempotencyKey(key) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.IdempotencyKey = key
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	receipt, err := create(request.Context(), session, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, receipt)
}
func (routes mdmApplicationRoutes) manifest(writer http.ResponseWriter, request *http.Request) {
	id := chi.URLParam(request, "manifestId")
	if request.URL.RawQuery != "" || !emptyBody(request) || len(id) != 32 {
		http.NotFound(writer, request)
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		http.NotFound(writer, request)
		return
	}
	manifest, err := routes.config.Service.ReadManifest(request.Context(), id)
	if err != nil {
		http.NotFound(writer, request)
		return
	}
	if uint64(len(manifest.Body)) > routes.config.ManifestBytes {
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if manifest.StandingVendor {
		// The bytes are immutable, but coverage and inventory freshness are not.
		writer.Header().Set("Cache-Control", "no-store")
	} else {
		writer.Header().Set("Cache-Control", "public, immutable, max-age=31536000")
	}
	writer.Header().Set("Content-Type", "application/xml; charset=utf-8")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	writer.Header().Set("Content-Disposition", "attachment; filename=\"manifest.plist\"")
	writer.WriteHeader(http.StatusOK)
	// #nosec G705 -- server-encoded plist, fixed non-HTML media type and nosniff.
	_, _ = writer.Write(manifest.Body)
}
func (routes mdmApplicationRoutes) deliveries(writer http.ResponseWriter, request *http.Request) {
	if !validOwnerOrAgentGET(request, routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolment, ok := lostModeEnrolmentID(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ReadDeliveries(request.Context(), session, enrolment)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmApplicationRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && exactSingletonHeader(request, "Content-Type", "application/json") && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}
func (routes mdmApplicationRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, appinstall.ErrInvalidDelivery), errors.Is(err, appinstall.ErrInvalidManifest):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, appinstall.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, appinstall.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, declarative.ErrAgentPackageNotEnabled), errors.Is(err, appinstall.ErrAgentConflict), errors.Is(err, appinstall.ErrIdempotencyConflict),
		errors.Is(err, appinstall.ErrAgentRetryUnconfirmed), errors.Is(err, mdm.ErrAgentPackagePredecessor), errors.Is(err, errAgentDeliveryReplayConflict),
		errors.Is(err, appinstall.ErrHomebrewPin), errors.Is(err, appinstall.ErrHomebrewNeedsPreparation), errors.Is(err, appinstall.ErrHomebrewRoute):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, appinstall.ErrAgentUnavailable):
		writeFailure(writer, FailureSet{Dependency: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func decodeApplication(fields map[string]json.RawMessage) (appinstall.Input, bool) {
	enrolment, one := decodeJSONString(fields["enrolmentId"])
	packageURL, two := decodeJSONString(fields["packageUrl"])
	shaText, three := decodeJSONString(fields["sha256"])
	bundle, four := decodeJSONString(fields["bundleIdentifier"])
	version, five := decodeJSONString(fields["expectedVersion"])
	chunks, six := decodeJSONStringArray(fields["chunkSHA256s"])
	size, seven := strictPositiveInt64(fields["size"])
	chunkSize, eight := strictNonnegativeInt(fields["chunkSize"])
	if !one || !two || !three || !four || !five || !six || !seven || !eight || !canonicalid.Valid(enrolment) || len(shaText) != 64 {
		return appinstall.Input{}, false
	}
	decoded, err := hex.DecodeString(shaText)
	if err != nil || len(decoded) != 32 {
		return appinstall.Input{}, false
	}
	var hash [32]byte
	copy(hash[:], decoded)
	packageFile := appinstall.Package{URL: packageURL, SHA256: hash, Size: size, ChunkSize: chunkSize}
	for _, chunkText := range chunks {
		if len(chunkText) != 64 {
			return appinstall.Input{}, false
		}
		raw, err := hex.DecodeString(chunkText)
		if err != nil || len(raw) != 32 {
			return appinstall.Input{}, false
		}
		var hash [32]byte
		copy(hash[:], raw)
		packageFile.Chunks = append(packageFile.Chunks, hash)
	}
	if packageFile.Validate() != nil {
		return appinstall.Input{}, false
	}
	return appinstall.Input{EnrolmentID: enrolment, Package: packageFile, BundleIdentifier: bundle, ExpectedVersion: version}, true
}
func strictPositiveInt64(raw json.RawMessage) (int64, bool) {
	value, err := strconv.ParseInt(string(raw), 10, 64)
	return value, err == nil && value > 0 && strconv.FormatInt(value, 10) == string(raw)
}
func strictNonnegativeInt(raw json.RawMessage) (int, bool) {
	value, err := strconv.ParseInt(string(raw), 10, 64)
	return int(value), err == nil && value >= 0 && value <= int64(^uint(0)>>1) && strconv.FormatInt(value, 10) == string(raw)
}
