package command

import (
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type deliveryAccess struct {
	authority *string
	person    *auth.DeliveryPrincipal
}

func (a deliveryAccess) allowed() bool {
	if a.authority == nil {
		return true
	}
	switch *a.authority {
	case "native_owner", "secret-owner":
		return a.person.HasPreset(authz.AdministrativePresets())
	case "remove-management":
		return a.person.HasPreset(authz.AdministrativePresets(), authz.DeviceDestructive)
	case "assignment-removal":
		return a.person.Has(authz.OperationsCreate, authz.DeviceDestructive)
	case "remote-destructive":
		return a.person.Has(authz.MDMRemoteOperations, authz.DeviceDestructive)
	case string(authz.DeviceDestructive):
		return a.person.Has(authz.DeviceDestructive)
	case string(authz.MDMRemoteOperations):
		return a.person.Has(authz.MDMRemoteOperations)
	case string(authz.MDMLostModeManage):
		return a.person.Has(authz.MDMLostModeManage)
	case string(authz.OperationsCreate):
		return a.person.Has(authz.OperationsCreate)
	case string(authz.SoftwareManage):
		return a.person.HasFleetWide(authz.SoftwareManage)
	case string(authz.DeviceSecretsReveal):
		return a.person.Has(authz.DeviceSecretsReveal)
	default:
		return false
	}
}
