package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/userenrol"
)

type servingPortalSources struct {
	profiles   userenrol.ProfileIssuer
	authorizer *endpoint.PreauthorizedEnrollmentService
	packages   userenrol.AgentPackages
}

// Only the serving process chooses the agent origin. Assemble the whole handler
// under the origin lock, but return it only after the binding commits.
func bindAndAssembleServingServer(ctx context.Context, process config.Config, applicationPool *pgxpool.Pool, routes httpapi.RouterConfig, services oidcOnlyServices, sources servingPortalSources, hostedCatalogue *hostedPackageCatalogue) (*http.Server, string, error) {
	pool, closePool, err := openPool(ctx, process.MigrationDatabaseURL, obs.DatabaseMigration)
	if err != nil {
		return nil, "", err
	}
	defer closePool()
	ctx, cancel := context.WithTimeout(ctx, process.MigrationApplyTimeout)
	defer cancel()

	var server *http.Server
	assemble := func(bound string) error {
		if routes.EnrollmentClaimQueue != nil {
			queue := *routes.EnrollmentClaimQueue
			// A later Apple MDM split does not move a console-bound agent.
			switch {
			case bound == process.PublicOrigin:
				queue.AgentEnrollmentMode = httpapi.AgentEnrollmentInteractive
			case routes.PreauthorizedEnrollment != nil && routes.Agent != nil && routes.Agent.PreauthorizedClaims != nil:
				queue.AgentEnrollmentMode = httpapi.AgentEnrollmentPreauthorisationRequired
			default:
				queue.AgentEnrollmentMode = httpapi.AgentEnrollmentPreauthorisationUnavailable
			}
			routes.EnrollmentClaimQueue = &queue
		}
		portal, err := newUserEnrolmentRuntime(process, bound, applicationPool, services.oidc, sources.profiles, sources.authorizer, sources.packages)
		if err != nil {
			return err
		}
		routes.UserEnrolment = portal
		if routes.AgentManagedScripts != nil {
			// Fence readiness to the persisted agent origin, which can differ
			// from the configured device origin after a split-host rollout.
			scripts := *routes.AgentManagedScripts
			scripts.AgentOrigin = bound
			scripts.Readiness = managedscript.NewIngress(applicationPool)
			routes.AgentManagedScripts = &scripts
		}
		notices, err := devicemessage.NewService(applicationPool)
		if err != nil {
			return err
		}
		if routes.Posture != nil {
			eligibility, ok := routes.Posture.Service.(devicemessage.GraceEligibility)
			if !ok {
				return errors.New("posture grace notice eligibility is unavailable")
			}
			notices = notices.WithGraceEligibility(eligibility)
		}
		routes.CompanionNotices = &httpapi.CompanionNoticeRoutesConfig{
			PublicOrigin: process.PublicOrigin, AgentOrigin: bound,
			Sessions: routes.BrowserSessions, Sender: notices,
			Agent: httpapi.AgentNoticeRoutesConfig{
				Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: notices,
			},
		}
		// Lifecycle and the real MDM connect handler are assembled together.
		// Leave the read explicitly unavailable when MDM cannot dispatch.
		if hostedCatalogue != nil && routes.MDMEnrolmentLifecycle != nil {
			routes.CompanionNotices.Agent.PendingNative = hostedCatalogue.Service
		}
		router, err := newServingRouter(routes, services)
		if err != nil {
			return err
		}
		server, err = newHTTPServer(process, bound, router, httpapi.DeviceHostGateObservability{Logger: routes.Logger, Observe: routes.Observe}, hostedCatalogue)
		return err
	}
	bound, err := selectServingAgentOrigin(ctx, pool, process, assemble)
	if err != nil {
		return nil, "", err
	}
	if bound != process.MDMDeviceOrigin() {
		routes.Logger.WarnContext(ctx, "agent origin is bound to the public origin; agent routes stay off the device origin")
	}
	return server, bound, nil
}

func selectServingAgentOrigin(ctx context.Context, pool *pgxpool.Pool, process config.Config, validate func(string) error) (string, error) {
	selected := process.MDMDeviceOrigin()
	return appschema.BindAgentOriginAfterValidation(ctx, pool, selected, func(bound string) error {
		if err := validateServingAgentOrigin(process, bound); err != nil {
			return err
		}
		if validate != nil {
			return validate(bound)
		}
		return nil
	})
}

var errServingAgentOriginMismatch = errors.New("configured device origin differs from the bound agent origin")

func validateServingAgentOrigin(process config.Config, bound string) error {
	// Do not start with an unguarded former device hostname. Edge
	// configuration may still forward requests for that hostname here.
	if bound != process.MDMDeviceOrigin() && bound != process.PublicOrigin {
		return errServingAgentOriginMismatch
	}
	return nil
}
