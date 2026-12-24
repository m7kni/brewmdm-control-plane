package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// ADE managed local administrator custody exists whenever MDM is configured:
// the policy and Owner routes, and the delivery-time AccountConfiguration and
// SetAutoAdminPassword materialiser and result observer. Passwords seal and
// open through the same instance DEK custody as device escrow. The same
// service is the check-in's AccountConfiguration queuer: newMDMRuntime wires
// it with checkin.WithAccountConfiguration, and tokenUpdateOwned calls it in
// the activating TokenUpdate transaction before queueDeviceConfiguredTx.
func newMDMLocalAdminRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, sessions httpapi.OwnerEnrollmentSessions) (*httpapi.MDMLocalAdminRoutesConfig, *localadmin.Service, error) {
	if process.MDM == nil {
		return nil, nil, nil
	}
	if pool == nil || custody == nil || sessions == nil {
		return nil, nil, errors.New("MDM local administrator storage unavailable")
	}
	service := localadmin.NewService(pool, custody, audit.NewPostgresAppender())
	return &httpapi.MDMLocalAdminRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin}, service, nil
}

// withLocalAdminMaterialiser routes AccountConfiguration and
// SetAutoAdminPassword to managed administrator custody. Without a route (no
// MDM secret materialiser at all) both stay unmaterialisable and park.
func withLocalAdminMaterialiser(secrets []mdmcommand.SecretMaterialiser, localAdmin *localadmin.Service) []mdmcommand.SecretMaterialiser {
	if localAdmin == nil {
		return secrets
	}
	for _, secret := range secrets {
		if route, ok := secret.(mdmcommand.SecretMaterialiserRoute); ok && route.ByRequest != nil {
			route.ByRequest["AccountConfiguration"] = localAdmin
			route.ByRequest["SetAutoAdminPassword"] = localAdmin
			return secrets
		}
	}
	return append(secrets, mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"AccountConfiguration": localAdmin, "SetAutoAdminPassword": localAdmin}})
}

// accountConfigurationQueuer finds the managed administrator service among the
// connect queue's materialisers: the one that builds AccountConfiguration also
// queues it. Without one, no AccountConfiguration is ever queued.
func accountConfigurationQueuer(secrets []mdmcommand.SecretMaterialiser) checkin.AccountConfigurationQueuer {
	for _, secret := range secrets {
		route, ok := secret.(mdmcommand.SecretMaterialiserRoute)
		if !ok {
			continue
		}
		if queuer, ok := route.ByRequest["AccountConfiguration"].(checkin.AccountConfigurationQueuer); ok {
			return queuer
		}
	}
	return nil
}
