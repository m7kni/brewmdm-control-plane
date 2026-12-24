package main

import (
	"testing"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// The production connect queue routes a service-certificate InstallProfile to
// the service-certificate materialiser, both Recovery Lock commands to
// Recovery Lock custody, the FileVault rotation placeholder to FileVault
// custody, hosted installs to the catalogue and other secret-bearing requests
// to the destructive materialiser; with none, no materialiser is installed and every
// secret-bearing command parks.
func TestMDMSecretMaterialisersRouteEachSecretToItsOwner(t *testing.T) {
	destructiveMaterialiser := &destructive.Materialiser{}
	serviceCertificates := &servicecert.Service{}
	recoveryLock := recoverylock.NewService(nil, nil, nil)
	fileVaultRotation := &rotation.Materialiser{}
	packages := &pkgcatalogue.Service{}
	secrets := mdmSecretMaterialisers(destructiveMaterialiser, serviceCertificates, recoveryLock, fileVaultRotation, packages)
	if len(secrets) != 1 {
		t.Fatalf("materialisers = %d, want one route", len(secrets))
	}
	route, ok := secrets[0].(mdmcommand.SecretMaterialiserRoute)
	if !ok {
		t.Fatalf("materialiser is %T, want a route", secrets[0])
	}
	if route.Default != mdmcommand.SecretMaterialiser(destructiveMaterialiser) {
		t.Fatal("the destructive materialiser is not the default")
	}
	if len(route.ByRequest) != 6 ||
		route.ByRequest["InstallEnterpriseApplication"] != mdmcommand.SecretMaterialiser(packages) ||
		route.ByRequest["RotateFileVaultKey"] != mdmcommand.SecretMaterialiser(fileVaultRotation) ||
		route.ByRequest["InstallProfile"] != mdmcommand.SecretMaterialiser(serviceCertificates) ||
		route.ByRequest["RemoveProfile"] != mdmcommand.SecretMaterialiser(serviceCertificates) ||
		route.ByRequest["SetRecoveryLock"] != mdmcommand.SecretMaterialiser(recoveryLock) ||
		route.ByRequest["VerifyRecoveryLock"] != mdmcommand.SecretMaterialiser(recoveryLock) {
		t.Fatalf("routing = %v", route.ByRequest)
	}
	if _, ok := mdmcommand.SecretMaterialiser(route).(mdmcommand.SecretResultObserver); !ok {
		t.Fatal("the route does not pass results to their custody owner")
	}
	if got := mdmSecretMaterialisers(nil, nil, nil, nil, nil); got != nil {
		t.Fatalf("no materialisers installed %v", got)
	}
	if only := mdmSecretMaterialisers(destructiveMaterialiser, nil, nil, nil, nil); len(only) != 1 || len(only[0].(mdmcommand.SecretMaterialiserRoute).ByRequest) != 0 {
		t.Fatalf("destructive-only route %v", only)
	}
}
