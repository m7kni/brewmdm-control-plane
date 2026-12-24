package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
)

type CredentialAlarmReadService interface {
	Active(context.Context, auth.Session) (credentialalarm.ActiveRead, error)
}

type CredentialAlarmRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        CredentialAlarmReadService
	ExpectedOrigin string
	Limits         adminapi.Limits
}

const credentialAlarmsPath = "/api/v1/mdm/credential-alarms" // #nosec G101 -- a public route path, not a credential.

// MountCredentialAlarmRoutes exposes the instance credential expiry alarm
// claims to the console health banner. It requires fleet.read from a live session,
// with no freshness requirement, and returns only kind, expiry, window and
// record time: no account hint, server identity, topic or credential bytes.
func MountCredentialAlarmRoutes(router chi.Router, config CredentialAlarmRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.Limits.ResponseBytes == 0 || config.Limits.ResponseBytes >= math.MaxInt64 {
		return errors.New("complete credential alarm read dependencies are required")
	}
	routes := credentialAlarmRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, get: mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: config.ExpectedOrigin}}}
	router.Method(http.MethodGet, credentialAlarmsPath, agentOperation{authz.FleetRead, routes.read})
	return nil
}

type credentialAlarmRoutes struct {
	config  CredentialAlarmRoutesConfig
	browser ownerEnrollmentRoutes
	get     mdmDeviceRoutes
}

func (r credentialAlarmRoutes) read(w http.ResponseWriter, req *http.Request) {
	if !r.get.validGET(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.Active(req.Context(), session)
	if err != nil {
		if errors.Is(err, credentialalarm.ErrReadForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
			return
		}
		writeFailure(w, FailureSet{Dependency: credentialalarm.ErrReadUnavailable})
		return
	}
	body, err := json.Marshal(out)
	if err != nil || uint64(len(body)) > r.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: credentialalarm.ErrReadUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
