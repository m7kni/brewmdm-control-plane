package command

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestDeliveryAuthorityAcceptsOnlyCommandRights(t *testing.T) {
	person := &auth.DeliveryPrincipal{User: uuid.New(), Assignment: uuid.New(), Role: authz.Owner}
	for _, right := range []string{"", "unrecognised", string(authz.FleetRead)} {
		access := deliveryAccess{authority: &right, inScope: true, person: person}
		if access.allowed() {
			t.Errorf("accepted %q as command authority", right)
		}
	}
}

// Issue #89 (docs/design/roles-and-scoped-access/design.md step 07): Owners and
// Admins may issue agent credentials, so delegated delivery continues for Admin
// on Admin-capable rights while Owner-only delivery stays structural Owner and
// loss of both Owner and Admin (e.g. Operator) ends delegated delivery.
func TestDelegatedDeliveryRequiresCurrentIssuer(t *testing.T) {
	right := string(authz.MDMRemoteOperations)
	adminAccess := deliveryAccess{authority: &right, inScope: true, person: &auth.DeliveryPrincipal{User: uuid.New(), Assignment: uuid.New(), Role: authz.Admin}}
	if !adminAccess.allowed() {
		t.Fatal("admin cannot request a remote command")
	}
	adminAccess.delegated = true
	if !adminAccess.allowed() {
		t.Fatal("admin delegated access refused for MDMRemoteOperations")
	}
	nativeOwner := "native_owner"
	adminOwnerOnly := deliveryAccess{authority: &nativeOwner, delegated: true, inScope: true, person: &auth.DeliveryPrincipal{User: uuid.New(), Assignment: uuid.New(), Role: authz.Admin}}
	if adminOwnerOnly.allowed() {
		t.Fatal("admin delegated access allowed for Owner-only native_owner delivery")
	}
	operatorAccess := deliveryAccess{authority: &right, inScope: true, person: &auth.DeliveryPrincipal{User: uuid.New(), Assignment: uuid.New(), Role: authz.Operator}}
	if !operatorAccess.allowed() {
		t.Fatal("operator cannot request a remote command in a browser")
	}
	operatorAccess.delegated = true
	if operatorAccess.allowed() {
		t.Fatal("delegated access survived loss of issuer authority")
	}
}

func TestSoftwareManageDeliveryRequiresUnrestrictedScope(t *testing.T) {
	right := string(authz.SoftwareManage)
	custom := &auth.DeliveryPrincipal{
		User:       uuid.New(),
		Assignment: uuid.New(),
		Role:       authz.Custom,
		Custom:     uuid.New(),
		Revision:   1,
		Grants:     []string{string(authz.FleetRead), string(authz.SoftwareManage)},
	}
	if !(deliveryAccess{authority: &right, inScope: true, restricted: false, person: custom}).allowed() {
		t.Fatal("unrestricted custom role with software.manage was refused")
	}
	if (deliveryAccess{authority: &right, inScope: true, restricted: true, person: custom}).allowed() {
		t.Fatal("group-restricted custom role with software.manage was allowed")
	}
	owner := &auth.DeliveryPrincipal{User: uuid.New(), Assignment: uuid.New(), Role: authz.Owner}
	if !(deliveryAccess{authority: &right, inScope: true, restricted: true, person: owner}).allowed() {
		t.Fatal("structural owner was refused software.manage delivery")
	}
}
