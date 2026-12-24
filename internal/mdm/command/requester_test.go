package command

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestDeliveryAuthorityAcceptsOnlyCommandRights(t *testing.T) {
	person := &auth.DeliveryPrincipal{User: uuid.New(), Role: authz.Owner}
	for _, right := range []string{"", "unrecognised", string(authz.FleetRead)} {
		access := deliveryAccess{authority: &right, inScope: true, person: person}
		if access.allowed() {
			t.Errorf("accepted %q as command authority", right)
		}
	}
}

func TestDelegatedDeliveryRequiresCurrentIssuer(t *testing.T) {
	right := string(authz.MDMRemoteOperations)
	access := deliveryAccess{authority: &right, inScope: true, person: &auth.DeliveryPrincipal{User: uuid.New(), Role: authz.Admin}}
	if !access.allowed() {
		t.Fatal("admin cannot request a remote command")
	}
	access.delegated = true
	if access.allowed() {
		t.Fatal("delegated access survived loss of issuer authority")
	}
}
