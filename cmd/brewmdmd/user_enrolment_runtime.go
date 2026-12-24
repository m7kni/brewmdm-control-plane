package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/userenrol"
)

// newUserEnrolmentRuntime shares the instance's startup-bound OIDC authority.
// It only offers downloads backed by the corresponding serving services.
func newUserEnrolmentRuntime(process config.Config, boundAgentOrigin string, pool *pgxpool.Pool, oidcRoutes *oidc.HTTPRoutesConfig, profiles userenrol.ProfileIssuer, authorizer *endpoint.PreauthorizedEnrollmentService, packages userenrol.AgentPackages) (*httpapi.UserEnrolmentRoutesConfig, error) {
	if oidcRoutes == nil {
		return nil, oidc.ErrUnavailable
	}
	authentication, ok := oidcRoutes.Authentication.(*oidc.StartupBoundAuthenticationFactory)
	if !ok || authentication == nil {
		return nil, oidc.ErrUnavailable
	}
	settings := userenrol.Config{Pool: pool, Audit: audit.NewPostgresAppender(), Settings: runtimesettings.NewEnrolmentPageSettings(pool), Authority: authentication, Profiles: profiles, AgentOrigin: boundAgentOrigin}
	// Split-origin agents need administrator-delivered enrolment. Do not select
	// a release or mint a setup authorisation on that path.
	if boundAgentOrigin == process.PublicOrigin && authorizer != nil && packages != nil {
		settings.Agents, settings.Packages = authorizer, packages
	}
	service, err := userenrol.New(settings)
	if err != nil {
		return nil, err
	}
	ceremony, err := oidc.NewEnrolmentHTTP(authentication, service)
	if err != nil {
		return nil, err
	}
	return &httpapi.UserEnrolmentRoutesConfig{
		Service: service, ExpectedOrigin: process.PublicOrigin, Ceremony: ceremony,
		AgentAdministratorDelivery: boundAgentOrigin != process.PublicOrigin,
	}, nil
}

func servingPortalProfiles(lifecycle *httpapi.MDMEnrolmentLifecycleRoutesConfig) userenrol.ProfileIssuer {
	if lifecycle == nil {
		return nil
	}
	profiles, _ := lifecycle.Service.(userenrol.ProfileIssuer)
	return profiles
}
