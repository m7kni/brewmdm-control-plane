package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

func bindProfileReturn(routes *httpapi.MDMDestructiveRoutesConfig, materialiser *destructive.Materialiser, lifecycle *httpapi.MDMEnrolmentLifecycleRoutesConfig, manager *brewcrypto.InstanceDEKManager) error {
	if routes == nil || lifecycle == nil {
		return errors.New("profile return dependencies unavailable")
	}
	issuer, ok := lifecycle.Service.(*enrolmentlife.Service)
	if !ok {
		return errors.New("profile return issuer unavailable")
	}
	return routes.Service.BindProfileReturn(materialiser, issuer, manager)
}

// Lock, Erase and ClearPasscode exist whenever MDM is configured. Every request
// re-proves fresh device.destructive authority in its own transaction. The
// materialiser is the connect queue's only path to a delivery-time secret.
func newMDMDestructiveRuntime(process config.Config, pool *pgxpool.Pool, sessions httpapi.OwnerEnrollmentSessions, factory *brewcrypto.TxCipherFactory) (*httpapi.MDMDestructiveRoutesConfig, *destructive.Materialiser, error) {
	if process.MDM == nil {
		return nil, nil, nil
	}
	if pool == nil || sessions == nil || factory == nil {
		return nil, nil, errors.New("MDM destructive command storage unavailable")
	}
	materialiser, err := destructive.NewMaterialiser(pool, factory)
	if err != nil {
		return nil, nil, err
	}
	credentials, err := ade.NewCredentialPreparation(pool, factory, factory.InstanceID())
	if err != nil {
		return nil, nil, err
	}
	service := destructive.NewService(pool, audit.NewPostgresAppender(), factory).WithADEReturnAdmission(credentials, process.MDMDeviceOrigin())
	return &httpapi.MDMDestructiveRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin}, materialiser, nil
}
