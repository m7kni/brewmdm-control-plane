package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
)

// ExternalDeviceMetadataReadService is the dedicated read/composition seam.
// Implementations re-authorize the Owner session in their transaction before
// reading the provider-owned snapshot and the agent-owned observation.
type ExternalDeviceMetadataReadService interface {
	ListProviderSummaries(context.Context, auth.Session) ([]externaldevicemetadata.ProviderSummary, error)
	ListExternalDevices(context.Context, auth.Session, uuid.UUID, string) (externaldevicemetadata.ExternalDevicePage, error)
	ListUncorrelatedEndpoints(context.Context, auth.Session, uuid.UUID) (externaldevicemetadata.UncorrelatedEndpointPage, error)
	DeviceMetadata(context.Context, auth.Session, uuid.UUID, uuid.UUID) (externaldevicemetadata.DeviceMetadataView, error)
}

type ExternalDeviceMetadataRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        ExternalDeviceMetadataReadService
	ExpectedOrigin string
	ResponseBytes  uint64
}

// MountExternalDeviceMetadataRoutes is intentionally separate from router.go;
// root composition can mount it once the provider service is available without
// changing the existing router-owned WIP.
func MountExternalDeviceMetadataRoutes(router chi.Router, config ExternalDeviceMetadataRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete external device metadata route dependencies are required")
	}
	routes := externalDeviceMetadataRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/external-device-metadata/providers", agentOperation{authz.FleetMetadataRead, routes.providers})
	router.Method(http.MethodGet, "/api/v1/external-device-metadata/providers/{providerConfigurationId}/devices", agentOperation{authz.FleetMetadataRead, routes.devices})
	router.Method(http.MethodGet, "/api/v1/external-device-metadata/providers/{providerConfigurationId}/uncorrelated/endpoints", agentOperation{authz.FleetMetadataRead, routes.uncorrelatedEndpoints})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/external-device-metadata", agentOperation{authz.FleetMetadataRead, routes.device})
	return nil
}

func (routes externalDeviceMetadataRoutes) providers(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	providers, err := routes.config.Service.ListProviderSummaries(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, http.StatusOK, struct {
		Providers []externaldevicemetadata.ProviderSummary `json:"providers"`
	}{Providers: providers})
}

type externalDeviceMetadataRoutes struct {
	config  ExternalDeviceMetadataRoutesConfig
	browser ownerEnrollmentRoutes
}

// ComposeExternalDeviceMetadataRoutes adds the external metadata routes ahead
// of an existing application handler. This keeps integration outside the
// shared router while preserving every existing route as the fallback.
func ComposeExternalDeviceMetadataRoutes(base http.Handler, config ExternalDeviceMetadataRoutesConfig) (http.Handler, error) {
	if base == nil {
		return nil, errors.New("base handler is required")
	}
	router := chi.NewRouter()
	var metadataAuthority routeAuthorityRegistry
	var mountErr error
	router.Group(func(group chi.Router) {
		group.Use(routeAuthorityBoundary(router, &metadataAuthority))
		mountErr = MountExternalDeviceMetadataRoutes(group, config)
	})
	if mountErr != nil {
		return nil, mountErr
	}
	var err error
	metadataAuthority, err = compileRouteAuthority(router, routeAuthorityManifest)
	if err != nil {
		return nil, err
	}
	router.Mount("/", base)
	return router, nil
}

func (routes externalDeviceMetadataRoutes) devices(writer http.ResponseWriter, request *http.Request) {
	providerID, status, ok := routes.providerQuery(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ListExternalDevices(request.Context(), session, providerID, status)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, http.StatusOK, result)
}

func (routes externalDeviceMetadataRoutes) uncorrelatedEndpoints(writer http.ResponseWriter, request *http.Request) {
	providerID, status, ok := routes.providerQuery(request)
	if !ok || status != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ListUncorrelatedEndpoints(request.Context(), session, providerID)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, http.StatusOK, result)
}

func (routes externalDeviceMetadataRoutes) device(writer http.ResponseWriter, request *http.Request) {
	providerID, ok := routes.singleProviderQuery(request)
	if !ok || !canonicalid.Valid(chi.URLParam(request, "deviceId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	deviceID, _ := canonicalid.Read(chi.URLParam(request, "deviceId"))
	result, err := routes.config.Service.DeviceMetadata(request.Context(), session, deviceID, providerID)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeJSON(writer, http.StatusOK, result)
}

func (routes externalDeviceMetadataRoutes) providerQuery(request *http.Request) (uuid.UUID, string, bool) {
	values := request.URL.Query()
	providerText := chi.URLParam(request, "providerConfigurationId")
	if providerText == "" {
		return uuid.Nil, "", false
	}
	providerID, err := canonicalid.Read(providerText)
	if err != nil {
		return uuid.Nil, "", false
	}
	status := ""
	if entries, present := values["status"]; present {
		if len(entries) != 1 || (entries[0] != string(externaldevicemetadata.CorrelationVerified) && entries[0] != string(externaldevicemetadata.CorrelationHigh) && entries[0] != string(externaldevicemetadata.CorrelationUncorrelated) && entries[0] != string(externaldevicemetadata.CorrelationConflict)) {
			return uuid.Nil, "", false
		}
		status = entries[0]
	}
	for key := range values {
		if key != "status" {
			return uuid.Nil, "", false
		}
	}
	return providerID, status, true
}

func (routes externalDeviceMetadataRoutes) singleProviderQuery(request *http.Request) (uuid.UUID, bool) {
	values := request.URL.Query()
	if len(values) != 1 || len(values["providerConfigurationId"]) != 1 || values["providerConfigurationId"][0] == "" {
		return uuid.Nil, false
	}
	providerID, err := canonicalid.Read(values["providerConfigurationId"][0])
	return providerID, err == nil
}

func (routes externalDeviceMetadataRoutes) authorizeGET(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if request == nil || request.Method != http.MethodGet || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(writer, request)
}

func (routes externalDeviceMetadataRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, externaldevicemetadata.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, externaldevicemetadata.ErrUnauthorized):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, externaldevicemetadata.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: externaldevicemetadata.ErrUnavailable})
	}
}

func (routes externalDeviceMetadataRoutes) writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	body, err := json.Marshal(value)
	if err != nil || uint64(len(body)) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: externaldevicemetadata.ErrUnavailable})
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}
