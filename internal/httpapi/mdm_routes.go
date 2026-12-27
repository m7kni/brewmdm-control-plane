package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// MDMRoutesConfig contains protocol handlers. The Platform SSO handlers use
// their own ADE challenge and browser correlation, not console session auth.
type MDMRoutesConfig struct {
	AccountDriven          http.Handler
	Watch                  http.Handler
	ACME                   http.Handler
	ADEWeb                 http.Handler
	ADE                    http.Handler
	ADEPlatformSSOStart    http.Handler
	ADEPlatformSSOCallback http.Handler
	CheckIn                http.Handler
	Connect                http.Handler
	Discovery              http.Handler
	SCEP                   http.Handler
	// ServiceCA, when set, publishes the built-in service CA's CRLs and
	// issuing certificates (#2948).
	ServiceCA ServiceCAPublication
}

// MountMDMRoutes mounts the complete enabled MDM ingress surface.
func MountMDMRoutes(router chi.Router, config MDMRoutesConfig) error {
	if router == nil || config.CheckIn == nil || config.Connect == nil || config.SCEP == nil {
		return errors.New("MDM routes require check-in, connect and SCEP handlers")
	}
	if config.AccountDriven != nil {
		router.Method(http.MethodGet, accountdriven.DiscoveryPath, config.AccountDriven)
		limited := newAccountDrivenAdmission(config.AccountDriven)
		router.Method(http.MethodPost, accountdriven.EnrollmentPath, limited)
		router.Method(http.MethodGet, accountdriven.AuthenticationPattern, limited)
		router.Method(http.MethodGet, accountdriven.EmployeeCallbackPath, limited)
	}
	if config.ADEPlatformSSOStart != nil || config.ADEPlatformSSOCallback != nil {
		if config.ADE == nil || config.ADEPlatformSSOStart == nil || config.ADEPlatformSSOCallback == nil {
			return errors.New("enabling Platform SSO requires ADE and both browser handlers")
		}
		router.Method(http.MethodGet, enrol.PlatformSSOStartPattern, config.ADEPlatformSSOStart)
		router.Method(http.MethodGet, oidc.PlatformSSOCallbackPath, config.ADEPlatformSSOCallback)
	}
	if config.ADEWeb != nil {
		if config.ADE == nil {
			return errors.New("web sign-in in Setup Assistant requires ADE")
		}
		router.Method(http.MethodGet, enrol.ADEWebPath, config.ADEWeb)
		router.Method(http.MethodGet, oidc.ADECallbackPath, config.ADEWeb)
	}
	if config.Watch != nil {
		router.Method(http.MethodPost, enrol.WatchEnrollmentPath, config.Watch)
	}
	if config.ADE != nil {
		router.Method(http.MethodPost, "/mdm/v1/ade/enroll", config.ADE)
	}
	router.Method(http.MethodPut, mdm.CheckInPath, config.CheckIn)
	router.Method(http.MethodPut, mdm.ConnectPath, config.Connect)
	if config.Discovery != nil {
		router.Method(http.MethodGet, mdm.DiscoveryPath, config.Discovery)
	}
	router.Method(http.MethodGet, "/mdm/v1/scep", config.SCEP)
	router.Method(http.MethodPost, "/mdm/v1/scep", config.SCEP)
	acme := newACMEAdmission()
	if config.ACME != nil {
		config.ACME = acme(config.ACME)
		router.Method("GET", "/mdm/v1/acme/directory", config.ACME)
		router.Method("GET", "/mdm/v1/acme/new-nonce", config.ACME)
		router.Method("HEAD", "/mdm/v1/acme/new-nonce", config.ACME)
		router.Method("POST", "/mdm/v1/acme/new-account", config.ACME)
		router.Method("POST", "/mdm/v1/acme/new-order", config.ACME)
		router.Method("POST", "/mdm/v1/acme/account/{acmeId}", config.ACME)
		router.Method("POST", "/mdm/v1/acme/account/{acmeId}/orders", config.ACME)
		router.Method("POST", "/mdm/v1/acme/order/{acmeId}", config.ACME)
		router.Method("POST", "/mdm/v1/acme/authz/{acmeId}", config.ACME)
		router.Method("POST", "/mdm/v1/acme/chall/{acmeId}", config.ACME)
		router.Method("POST", "/mdm/v1/acme/order/{acmeId}/finalize", config.ACME)
		router.Method("POST", "/mdm/v1/acme/cert/{acmeId}", config.ACME)
	}
	if config.ServiceCA != nil {
		mountServiceCAPublication(router, limitedServiceCA{config.ServiceCA, acme(http.HandlerFunc(config.ServiceCA.ServeACME))})
	}
	return nil
}
