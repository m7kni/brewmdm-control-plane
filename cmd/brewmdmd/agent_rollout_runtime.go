package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

// newAgentRolloutService composes automatic agent enrolment (#4139). A group's
// setting turns it on, in the console. Without the pre-authorised enrolment key
// the service lists and settles deliveries but starts none.
func newAgentRolloutService(process config.Config, pool *pgxpool.Pool) (*agentrollout.Service, error) {
	rollout := agentrollout.Config{LookupMAC: endpoint.PreauthorizedEnrollmentLookupMAC, ApprovalOrigin: process.PublicOrigin}
	if process.PreauthorizedEnrollmentConfigured() {
		rollout.LookupKey, rollout.LookupKeyVersion = process.PreauthorizedEnrollmentLookupKey(), process.PreauthorizedEnrollmentLookupKeyVersion
	}
	return agentrollout.NewService(pool, rollout)
}

// withAgentRolloutMaterialiser puts agent rollout in front of the InstallProfile
// owner. It answers only the commands its own deliveries queued.
func withAgentRolloutMaterialiser(secrets []mdmcommand.SecretMaterialiser, rollout *agentrollout.Service) []mdmcommand.SecretMaterialiser {
	for _, secret := range secrets {
		if route, ok := secret.(mdmcommand.SecretMaterialiserRoute); ok && route.ByRequest != nil {
			owner, routed := route.ByRequest["InstallProfile"]
			if !routed {
				owner = route.Default
			}
			route.ByRequest["InstallProfile"] = rollout.Materialiser(owner)
			return secrets
		}
	}
	return append(secrets, mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"InstallProfile": rollout.Materialiser(nil)}})
}
