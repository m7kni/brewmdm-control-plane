package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
)

const settingsPath = "/api/v1/mdm/enrolments/{enrolmentId}/configuration/settings"

type mdmSettingsReader interface {
	Settings(context.Context, auth.Session, string, bool) (layerread.Settings, error)
}
type MDMConfigurationReadService interface {
	Configuration(context.Context, auth.Session, string) (layerread.Configuration, error)
}

// MDMGroupOverlapService is the optional second read of the configuration
// service: the setting overlaps a payload being assigned to groups has with
// what their members already have assigned. A service without it mounts only
// the per-device read.
type MDMGroupOverlapService interface {
	GroupOverlaps(context.Context, auth.Session, layerread.GroupOverlapQuery) (layerread.GroupOverlaps, error)
}
type MDMConfigurationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMConfigurationReadService
	ExpectedOrigin string
	ResponseBytes  uint64
}

// MountMDMConfigurationRoutes is deliberately separate from runtime wiring.
// It exposes no authoring, composition, queue or profile-delivery operation.
func MountMDMConfigurationRoutes(router chi.Router, config MDMConfigurationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete MDM configuration read route dependencies are required")
	}
	routes := mdmConfigurationRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/mdm/enrolments/{enrolmentId}/configuration", agentOperation{authz.FleetRead, routes.configuration})
	if _, ok := config.Service.(mdmSettingsReader); ok {
		router.Method(http.MethodGet, settingsPath, agentOperation{authz.FleetRead, routes.settings(false)})
		router.Method(http.MethodGet, settingsPath+"/values", agentOperation{"", routes.settings(true)})
	}
	if _, ok := config.Service.(MDMGroupOverlapService); ok {
		router.Method(http.MethodGet, mdmGroupSettingOverlapsPath, agentOperation{authz.FleetRead, routes.groupOverlaps})
	}
	return nil
}

const mdmGroupSettingOverlapsPath = "/api/v1/mdm/group-setting-overlaps"

type mdmConfigurationRoutes struct {
	config  MDMConfigurationRoutesConfig
	browser ownerEnrollmentRoutes
}

func (r mdmConfigurationRoutes) configuration(w http.ResponseWriter, req *http.Request) {
	// Share the existing browser read transport predicate, not its service or
	// authorization decision: this service rechecks persisted fleet.read itself.
	readTransport := mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: r.config.ExpectedOrigin}}
	if !readTransport.validGET(req) || !canonicalid.Valid(chi.URLParam(req, "enrolmentId")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	result, err := r.config.Service.Configuration(req.Context(), session, chi.URLParam(req, "enrolmentId"))
	r.writeConfiguration(w, result, err)
}

func (r mdmConfigurationRoutes) settings(values bool) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		transport := mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: r.config.ExpectedOrigin}}
		id := chi.URLParam(req, "enrolmentId")
		if !transport.validGET(req) || !canonicalid.Valid(id) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := r.browser.authorizeRequest(w, req)
		if !ok {
			return
		}
		result, err := r.config.Service.(mdmSettingsReader).Settings(req.Context(), session, id, values)
		r.writeConfiguration(w, result, err)
	}
}
func (r mdmConfigurationRoutes) writeConfiguration(w http.ResponseWriter, result any, err error) {
	if err != nil {
		switch {
		case errors.Is(err, layerread.ErrInvalidInput):
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
		case errors.Is(err, layerread.ErrForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, layerread.ErrNotFound):
			writeFailure(w, FailureSet{Resource: err})
		default:
			writeFailure(w, FailureSet{Dependency: layerread.ErrUnavailable})
		}
		return
	}
	body, err := json.Marshal(result)
	if err != nil || uint64(len(body)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: layerread.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// groupOverlapQuery reads the closed query of the group overlap read: only the
// known keys, each value once except the group lists.
func groupOverlapQuery(req *http.Request) (layerread.GroupOverlapQuery, bool) {
	values, ok := closedQuery(req, []string{"groupId", "excludeGroupId"}, "kind", "sourceId", "layerAssignmentId")
	if !ok {
		return layerread.GroupOverlapQuery{}, false
	}
	return layerread.GroupOverlapQuery{
		LayerAssignmentID: values.Get("layerAssignmentId"), Kind: values.Get("kind"), SourceID: values.Get("sourceId"),
		Include: values["groupId"], Exclude: values["excludeGroupId"],
	}, true
}

// groupOverlaps serves the group overlap read. The route's agent capability is
// fleet.read; the service also requires device-groups.read, and operations.read
// for a standing group assignment, in its own snapshot.
func (r mdmConfigurationRoutes) groupOverlaps(w http.ResponseWriter, req *http.Request) {
	service, ok := r.config.Service.(MDMGroupOverlapService)
	origins := req.Header.Values("Origin")
	query, valid := groupOverlapQuery(req)
	if !ok || !valid || req.Method != http.MethodGet || !emptyBody(req) ||
		!ownerTransportHeader(req, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(req, "Sec-Fetch-Mode", "cors") ||
		headerPresent(req, "Content-Type") || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") ||
		len(origins) > 1 || (len(origins) == 1 && origins[0] != r.config.ExpectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	result, err := service.GroupOverlaps(req.Context(), session, query)
	if err != nil {
		switch {
		case errors.Is(err, layerread.ErrInvalidInput):
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
		case errors.Is(err, layerread.ErrForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, layerread.ErrNotFound):
			writeFailure(w, FailureSet{Resource: err})
		default:
			writeFailure(w, FailureSet{Dependency: layerread.ErrUnavailable})
		}
		return
	}
	body, err := json.Marshal(result)
	if err != nil || uint64(len(body)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: layerread.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
