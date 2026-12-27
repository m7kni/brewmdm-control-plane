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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
)

const (
	mdmEnrolmentSetupPath = "/api/v1/mdm/enrolments/{enrolmentId}/setup-progress"
	mdmDeviceSetupPath    = "/api/v1/devices/{deviceId}/setup-progress"
)

// MDMSetupProgressService reads the setup tasks of one Mac by its enrolment or
// by the agent device correlated with it. It re-authorises the session's
// fleet.read in the snapshot that serves the read.
type MDMSetupProgressService interface {
	ForEnrolment(context.Context, auth.Session, string) (setupprogress.Progress, error)
	ForDevice(context.Context, auth.Session, string) (setupprogress.Progress, error)
}

type MDMSetupProgressRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMSetupProgressService
	AgentService   AgentSetupProgressService
	ExpectedOrigin string
	ResponseBytes  uint64
}

// MountMDMSetupProgressRoutes registers the console reads and, when composed,
// the device-session read. They expose no mutation and queue nothing.
func MountMDMSetupProgressRoutes(router chi.Router, config MDMSetupProgressRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete MDM setup progress read dependencies are required")
	}
	routes := mdmSetupProgressRoutes{
		config:  config,
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		get:     mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: config.ExpectedOrigin}},
	}
	router.Method(http.MethodGet, mdmEnrolmentSetupPath, agentOperation{authz.FleetRead, routes.enrolment})
	router.Method(http.MethodGet, mdmDeviceSetupPath, agentOperation{authz.FleetRead, routes.device})
	if config.AgentService != nil {
		router.Get(agentSetupProgressPath, routes.agent)
	}
	return nil
}

type mdmSetupProgressRoutes struct {
	config  MDMSetupProgressRoutesConfig
	browser ownerEnrollmentRoutes
	get     mdmDeviceRoutes
}

func (r mdmSetupProgressRoutes) enrolment(w http.ResponseWriter, req *http.Request) {
	r.read(w, req, "enrolmentId", r.config.Service.ForEnrolment)
}

func (r mdmSetupProgressRoutes) device(w http.ResponseWriter, req *http.Request) {
	r.read(w, req, "deviceId", r.config.Service.ForDevice)
}

func (r mdmSetupProgressRoutes) read(w http.ResponseWriter, req *http.Request, parameter string, read func(context.Context, auth.Session, string) (setupprogress.Progress, error)) {
	id := chi.URLParam(req, parameter)
	if !r.get.validGET(req) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	result, err := read(req.Context(), session, id)
	if err != nil {
		switch {
		case errors.Is(err, setupprogress.ErrInvalid):
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
		case errors.Is(err, setupprogress.ErrForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, setupprogress.ErrNotFound):
			writeFailure(w, FailureSet{Resource: err})
		default:
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	body, err := json.Marshal(result)
	if err != nil || uint64(len(body)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: setupprogress.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
