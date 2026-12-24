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
