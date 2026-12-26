package command

import (
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type deliveryAccess struct {
	authority  *string
	delegated  bool
	inScope    bool
	restricted bool
	person     *auth.DeliveryPrincipal
}

func (a deliveryAccess) allowed() bool {
	if a.authority == nil {
		return true
	}
	if !a.inScope || a.person == nil || (a.delegated && !authz.CanIssueAgentGrant(a.person.Role)) {
		return false
	}
	switch *a.authority {
	case "native_owner", "secret-owner":
		return authz.IsStructuralOwner(a.person.Role)
	case "remove-management":
		return authz.CanEraseDeviceData(a.person.Role) && a.person.Has(authz.DeviceDestructive)
	case "assignment-removal":
		return a.person.Has(authz.OperationsCreate) && a.person.Has(authz.DeviceDestructive)
	case "remote-destructive":
		return a.person.Has(authz.MDMRemoteOperations) && a.person.Has(authz.DeviceDestructive)
	case string(authz.DeviceDestructive):
		return a.person.Has(authz.DeviceDestructive)
	case string(authz.MDMRemoteOperations):
		return a.person.Has(authz.MDMRemoteOperations)
	case string(authz.MDMLostModeManage):
		return a.person.Has(authz.MDMLostModeManage)
	case string(authz.OperationsCreate):
		return a.person.Has(authz.OperationsCreate)
	case string(authz.SoftwareManage):
		return a.person.HasFleetWide(authz.SoftwareManage, a.restricted)
	case string(authz.DeviceSecretsReveal):
		return a.person.Has(authz.DeviceSecretsReveal)
	default:
		return false
	}
}
