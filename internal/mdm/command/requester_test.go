package command

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func deliveryPerson(role authz.Role) *auth.DeliveryPrincipal {
	return &auth.DeliveryPrincipal{User: uuid.New(), Assignments: []auth.DeliveryAssignment{{Assignment: uuid.New(), Role: role}}}
}

func TestDeliveryAuthorityAcceptsOnlyCommandRights(t *testing.T) {
	person := deliveryPerson(authz.Owner)
	for _, right := range []string{"", "unrecognised", string(authz.FleetRead)} {
		access := deliveryAccess{authority: &right, person: person}
		if access.allowed() {
			t.Errorf("accepted %q as command authority", right)
		}
	}
}

func TestDelegatedDeliveryRequiresCurrentIssuer(t *testing.T) {
	right := string(authz.MDMRemoteOperations)
	adminAccess := deliveryAccess{authority: &right, person: deliveryPerson(authz.Admin)}
	if !adminAccess.allowed() {
		t.Fatal("admin cannot request a remote command")
	}
	adminAccess.person.Delegated = true
	if !adminAccess.allowed() {
		t.Fatal("admin delegated access refused for MDMRemoteOperations")
	}
	for _, right := range []string{"native_owner", "secret-owner"} {
		access := deliveryAccess{authority: &right, person: adminAccess.person}
		if !access.allowed() {
			t.Fatalf("Admin issuer refused for %s", right)
		}
		access.person = deliveryPerson(authz.Operator)
		access.person.Delegated = true
		if access.allowed() {
			t.Fatalf("demoted issuer allowed for %s", right)
		}
	}
	operatorAccess := deliveryAccess{authority: &right, person: deliveryPerson(authz.Operator)}
	if !operatorAccess.allowed() {
		t.Fatal("operator cannot request a remote command in a browser")
	}
	operatorAccess.person.Delegated = true
	if operatorAccess.allowed() {
		t.Fatal("delegated access survived loss of issuer authority")
	}
}

func TestDeliveryNeedsOneCompleteAssignment(t *testing.T) {
	right := "assignment-removal"
	person := deliveryPerson(authz.Operator)
	person.Assignments = append(person.Assignments, auth.DeliveryAssignment{Assignment: uuid.New(), Role: authz.Custom, Custom: uuid.New(), Revision: 1, Grants: []string{string(authz.FleetRead), string(authz.DeviceDestructive)}})
	access := deliveryAccess{authority: &right, person: person}
	if !person.Has(authz.DeviceDestructive) || !person.Has(authz.OperationsCreate) {
		t.Fatal("fixture lacks one of the separate rights")
	}
	if access.allowed() {
		t.Fatal("joined partial grants for removal")
	}
	person.Assignments = append(person.Assignments, deliveryPerson(authz.Admin).Assignments...)
	if !access.allowed() {
		t.Fatal("complete assignment did not permit removal")
	}
}

func TestSoftwareManageDeliveryRequiresUnrestrictedScope(t *testing.T) {
	right := string(authz.SoftwareManage)
	custom := deliveryPerson(authz.Custom)
	grant := &custom.Assignments[0]
	grant.Custom = uuid.New()
	grant.Revision = 1
	grant.Grants = []string{string(authz.FleetRead), string(authz.SoftwareManage)}
	if !(deliveryAccess{authority: &right, person: custom}).allowed() {
		t.Fatal("unrestricted custom role with software.manage was refused")
	}
	grant.Limited = true
	custom.Assignments = append(custom.Assignments, deliveryPerson(authz.Auditor).Assignments...)
	if (deliveryAccess{authority: &right, person: custom}).allowed() {
		t.Fatal("group-restricted custom role with software.manage was allowed")
	}
	custom.Assignments = append(custom.Assignments, deliveryPerson(authz.Owner).Assignments...)
	if !(deliveryAccess{authority: &right, person: custom}).allowed() {
		t.Fatal("structural owner was refused software.manage delivery")
	}
}
