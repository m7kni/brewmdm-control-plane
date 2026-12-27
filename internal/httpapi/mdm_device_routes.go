package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// MDMDeviceReadService is the MDM-specific read boundary. The implementation
// re-authorizes the authenticated browser session in its transaction.
type MDMDeviceReadService interface {
	Device(context.Context, auth.Session, string) (deviceread.Device, error)
	Uncorrelated(context.Context, auth.Session) ([]deviceread.UncorrelatedEnrolment, error)
}

type MDMDeviceRoutesConfig struct {
	Sessions          OwnerEnrollmentSessions
	Service           MDMDeviceReadService
	ExpectedOrigin    string
	ResponseBytes     uint64
	Limits            adminapi.Limits
	FleetCertificates FleetCertificateRead
	// FileVaultRotationEnabled is derived from the composed rotation route.
	FileVaultRotationEnabled bool
	// SetupAssistantReleaseEnabled is derived from the composed remote
	// operations route, which also enables management removal readback.
	SetupAssistantReleaseEnabled bool
	// FileVaultRevealEnabled is derived from the composed FileVault reveal routes.
	FileVaultRevealEnabled bool
	// FileVaultAgentApprovalEnabled follows the mounted browser approval route.
	FileVaultAgentApprovalEnabled bool
	// returnToService follows the mounted admission service, not a setting.
	returnToService *destructive.Service
}

// MountMDMDeviceRoutes registers the owner-console MDM reads. Composition is
// intentionally separate so the application runtime owns mounting them.
func MountMDMDeviceRoutes(router chi.Router, config MDMDeviceRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete MDM device read route dependencies are required")
	}
	if config.Limits.PageItems == 0 {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return err
		}
		config.Limits = limits
	}
	config.Limits.ResponseBytes = config.ResponseBytes
	routes := mdmDeviceRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/mdm", agentOperation{authz.FleetRead, routes.device})
	router.Method(http.MethodGet, "/api/v1/mdm/uncorrelated-enrolments", agentOperation{authz.FleetRead, routes.uncorrelated})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolment-rebind-refusals", agentOperation{authz.FleetRead, routes.enrolmentRebindRefusals})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolments", agentOperation{authz.FleetRead, routes.enrolments})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolments/{enrolmentId}", agentOperation{authz.FleetRead, routes.enrolment})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolments/{enrolmentId}/commands", agentOperation{authz.FleetRead, routes.commandHistory})
	if config.FleetCertificates != nil {
		router.Method(http.MethodGet, fleetCertificatesPath, agentOperation{authz.FleetRead, routes.fleetCertificates})
	}
	return nil
}

type mdmDeviceRoutes struct {
	config  MDMDeviceRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes mdmDeviceRoutes) device(writer http.ResponseWriter, request *http.Request) {
	const identityQuery = "view=identity"
	identityOnly := request.URL.RawQuery == identityQuery
	deviceID := chi.URLParam(request, "deviceId")
	validRequest := routes.validGET(request) || (identityOnly && routes.validGETQuery(request, identityQuery))
	if !validRequest || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if identityOnly {
		service, ok := routes.config.Service.(interface {
			DeviceIdentity(context.Context, auth.Session, string) (deviceread.DeviceIdentity, error)
		})
		if !ok {
			routes.failure(writer, deviceread.ErrUnavailable)
			return
		}
		result, err := service.DeviceIdentity(request.Context(), session, deviceID)
		if err != nil {
			routes.failure(writer, err)
			return
		}
		routes.writeJSON(writer, result)
		return
	}
	var result deviceread.Device
	var err error
	if service, ok := routes.config.Service.(interface {
		DeviceWithActions(context.Context, auth.Session, string, deviceread.DeviceActions) (deviceread.Device, error)
	}); ok {
		result, err = service.DeviceWithActions(request.Context(), session, deviceID, deviceread.DeviceActions{FileVaultRotation: routes.config.FileVaultRotationEnabled, SetupAssistantRelease: routes.config.SetupAssistantReleaseEnabled})
	} else if service, ok := routes.config.Service.(interface {
		DeviceWithFileVaultRotation(context.Context, auth.Session, string, bool) (deviceread.Device, error)
	}); ok {
		result, err = service.DeviceWithFileVaultRotation(request.Context(), session, deviceID, routes.config.FileVaultRotationEnabled)
	} else {
		result, err = routes.config.Service.Device(request.Context(), session, deviceID)
	}
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeInventoryJSON(writer, result)
}

func (routes mdmDeviceRoutes) uncorrelated(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Uncorrelated(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, struct {
		Enrolments []deviceread.UncorrelatedEnrolment `json:"enrolments"`
	}{Enrolments: result})
}

func (routes mdmDeviceRoutes) validGET(request *http.Request) bool {
	return routes.validGETQuery(request, "")
}

func (routes mdmDeviceRoutes) validGETQuery(request *http.Request, rawQuery string) bool {
	if request == nil || request.Method != http.MethodGet || request.URL.RawQuery != rawQuery || request.URL.ForceQuery || !emptyBody(request) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

func (routes mdmDeviceRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, deviceread.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, deviceread.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, deviceread.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: deviceread.ErrUnavailable})
	}
}

// writeInventoryJSON writes a read that carries a device's inventory lists.
// They have no item cap, so the bound holds several full device replies.
func (routes mdmDeviceRoutes) writeInventoryJSON(writer http.ResponseWriter, value any) {
	routes.config.ResponseBytes = max(routes.config.ResponseBytes, uint64(mdminventory.DeviceReadBytes())) // #nosec G115 -- a positive limit.
	routes.writeJSON(writer, value)
}

func (routes mdmDeviceRoutes) writeJSON(writer http.ResponseWriter, value any) {
	body, err := json.Marshal(value)
	if err != nil || uint64(len(body)) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: deviceread.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

// Enrolment reads use a separate boundary so agent-device collaborators cannot
// accidentally interpret enrolment UUIDs as managed endpoint identities.
type MDMEnrolmentReadService interface {
	SearchEnrolments(context.Context, auth.Session, string, deviceread.EnrolmentListState, string, adminapi.Limits) (deviceread.EnrolmentPage, error)
	Enrolment(context.Context, auth.Session, string) (deviceread.EnrolmentDetail, error)
}

func (routes mdmDeviceRoutes) enrolments(writer http.ResponseWriter, request *http.Request) {
	cursor, state, search, valid := routes.enrolmentListQuery(request)
	if !valid {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(MDMEnrolmentReadService)
	if !ok {
		routes.failure(writer, deviceread.ErrUnavailable)
		return
	}
	result, err := service.SearchEnrolments(request.Context(), session, cursor, state, search, routes.config.Limits)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, result)
}
func (routes mdmDeviceRoutes) enrolment(writer http.ResponseWriter, request *http.Request) {
	id := chi.URLParam(request, "enrolmentId")
	eligibilityOnly, valid := routes.enrolmentDetailQuery(request)
	if !valid || !canonicalid.Valid(id) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(MDMEnrolmentReadService)
	if !ok {
		routes.failure(writer, deviceread.ErrUnavailable)
		return
	}
	// Selected fleet reads exclude operation eligibility and return-to-service choices.
	if session.SelectedGrant != nil && (eligibilityOnly || headerPresent(request, "Prefer")) {
		writeFailure(writer, FailureSet{Authorization: deviceread.ErrForbidden})
		return
	}
	if eligibilityOnly {
		eligibilityService, ok := service.(interface {
			EnrolmentEligibilityWithRuntime(context.Context, auth.Session, string, deviceread.EnrolmentRuntime) (deviceread.EnrolmentEligibility, error)
		})
		if !ok {
			routes.failure(writer, deviceread.ErrUnavailable)
			return
		}
		result, err := eligibilityService.EnrolmentEligibilityWithRuntime(request.Context(), session, id, deviceread.EnrolmentRuntime{
			RemoteOperations: routes.config.SetupAssistantReleaseEnabled,
		})
		if err != nil {
			routes.failure(writer, err)
			return
		}
		routes.writeJSON(writer, result)
		return
	}
	var result deviceread.EnrolmentDetail
	var err error
	var returnToService *destructive.Service
	if routes.config.returnToService != nil {
		writer.Header().Add("Vary", "Prefer")
		if prefer, ok := exactSingletonHeaderValue(request, "Prefer"); ok && prefer == returnToServiceChoicesPreference && session.ReadGrant == nil {
			returnToService = routes.config.returnToService
		}
	}
	if runtime, ok := service.(interface {
		EnrolmentWithRuntime(context.Context, auth.Session, string, deviceread.EnrolmentRuntime) (deviceread.EnrolmentDetail, error)
	}); ok && session.SelectedGrant == nil {
		result, err = runtime.EnrolmentWithRuntime(request.Context(), session, id, deviceread.EnrolmentRuntime{
			FileVaultReveal:        routes.config.FileVaultRevealEnabled,
			FileVaultAgentApproval: routes.config.FileVaultAgentApprovalEnabled,
			RemoteOperations:       routes.config.SetupAssistantReleaseEnabled,
			ReturnToService:        returnToService,
		})
	} else {
		result, err = service.Enrolment(request.Context(), session, id)
	}
	if err != nil {
		routes.failure(writer, err)
		return
	}
	if returnToService != nil {
		writer.Header().Set("Preference-Applied", returnToServiceChoicesPreference)
	}
	routes.writeInventoryJSON(writer, result)
}

// Keep the no-preference detail shape compatible with strict readers.
const returnToServiceChoicesPreference = "return-to-service-choices"

// enrolmentDetailQuery accepts an optional view=eligibility query parameter,
// keeping all strict GET headers and body rules intact.
func (routes mdmDeviceRoutes) enrolmentDetailQuery(request *http.Request) (bool, bool) {
	if request == nil {
		return false, false
	}
	copyRequest := request.Clone(request.Context())
	copyURL := *request.URL
	copyURL.RawQuery = ""
	copyURL.ForceQuery = false
	copyRequest.URL = &copyURL
	if !routes.validGET(copyRequest) || request.URL.ForceQuery ||
		uint64(len(request.URL.RawQuery)) > uint64(len("view=eligibility")) {
		return false, false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || (request.URL.RawQuery != "" && len(values) == 0) {
		return false, false
	}
	for name, list := range values {
		if name != "view" || len(list) != 1 || list[0] != "eligibility" {
			return false, false
		}
	}
	return values.Has("view"), true
}

// enrolmentListQuery accepts an optional cursor, state and literal search, each
// at most once. An absent state means active.
func (routes mdmDeviceRoutes) enrolmentListQuery(request *http.Request) (string, deviceread.EnrolmentListState, string, bool) {
	if request == nil {
		return "", "", "", false
	}
	// Retain all strict GET headers/body rules without relaxing existing routes.
	copyRequest := request.Clone(request.Context())
	copyURL := *request.URL
	copyURL.RawQuery = ""
	copyURL.ForceQuery = false
	copyRequest.URL = &copyURL
	if !routes.validGET(copyRequest) || request.URL.ForceQuery ||
		uint64(len(request.URL.RawQuery)) > 6*routes.config.Limits.CursorUTF8Bytes+uint64(len("cursor=&state=checked-out&search=")) {
		return "", "", "", false
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || (request.URL.RawQuery != "" && len(values) == 0) {
		return "", "", "", false
	}
	for name, list := range values {
		if (name != "cursor" && name != "state" && name != "search") || len(list) != 1 {
			return "", "", "", false
		}
	}
	state := deviceread.EnrolmentListActive
	if raw, present := values["state"]; present {
		parsed, known := deviceread.ParseEnrolmentListState(raw[0])
		if !known {
			return "", "", "", false
		}
		state = parsed
	}
	if cursor := values.Get("cursor"); values.Has("cursor") && (uint64(len(cursor)) > routes.config.Limits.CursorUTF8Bytes || !canonicalid.Valid(cursor)) {
		return "", "", "", false
	}
	return values.Get("cursor"), state, values.Get("search"), true
}
