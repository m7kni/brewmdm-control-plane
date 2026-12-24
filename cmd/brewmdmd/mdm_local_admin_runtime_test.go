package main

import (
	"testing"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// The runServer wiring of the check-in hook is accepted as untested here: this
// wrapper and the hook are unit and integration tested, and a runServer test
// needs the whole runtime (database, custody, ADE and listeners) for one line
// of wiring.
//
// The managed administrator service that builds AccountConfiguration is the
// one the check-in wires to queue it; without it nothing is queued.
func TestAccountConfigurationQueuerIsTheLocalAdminMaterialiser(t *testing.T) {
	if accountConfigurationQueuer(nil) != nil {
		t.Fatal("a queuer was found with no materialisers")
	}
	service := localadmin.NewService(nil, nil, nil)
	secrets := withLocalAdminMaterialiser(mdmSecretMaterialisers(nil, nil, nil, nil, nil), service)
	if got := accountConfigurationQueuer(secrets); got != service {
		t.Fatalf("queuer %v, want the local admin service", got)
	}
	existing := withLocalAdminMaterialiser([]mdmcommand.SecretMaterialiser{mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{}}}, service)
	if got := accountConfigurationQueuer(existing); got != service {
		t.Fatal("queuer not found in an existing route")
	}
}
