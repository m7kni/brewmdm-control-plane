package authz

import "slices"

// Grantable is the closed vocabulary that a future custom role may hold.
// It is explicit, not derived from Admin: adding an administrative capability
// to a preset must never silently make it grantable.
func Grantable() CapabilitySet {
	return capabilitySet(
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, FleetMetadataManage, FleetMetadataRedact,
		DeviceGroupsRead, DeviceGroupsManage, FleetRingRead, FleetRingManage, EndpointUpdateRead, EndpointUpdateManage,
		OperationsRead, OperationsCreate, OperationsCancel, PolicyRead, AccessRead, GovernanceRead,
		CatalogueRequestsRead, CatalogueRequestsManage, ReportsRead, ReportsManage,
		BrewConfigurationRead, BrewConfigurationManage, CommandsRead, CommandsRun,
		CustomAttributesRead, CustomAttributesManage, ConformanceRead, MDMLostModeManage, MDMLocationRead,
		AuditRead, VettedCommandsRun, DeviceDestructive,
	)
}

// PresetOnly cannot appear in custom roles, even though Admin holds it.
// DiagnosticsManage joined Admin for #359 (Admin edits diagnostics levels);
// it stays out of Grantable so the custom-role CHECK is unchanged. The script
// capabilities stay out for the same reason. SoftwareManage is the Owner and
// Admin decision on what may run on a Mac. Fleet configuration is theirs too: an
// apply writes groups, profile assignments and ADE definitions in one step.
func PresetOnly() CapabilitySet {
	return capabilitySet(AccessMutate, GovernanceMutate, DeviceSecretsReveal, DiagnosticsManage, MDMRemoteOperations, MDMCommandsCancel, MDMEnrolmentLinksManage,
		ScriptsManage, ScriptsRun, SoftwareManage, FleetConfigExport, FleetConfigPlan, FleetConfigApply)
}

// OwnerReserved remains confined to the immutable Owner preset. Structural
// Owner predicates are separate and cannot be manufactured by holding a set.
func OwnerReserved() CapabilitySet {
	return capabilitySet(DeviceApprove, DeviceRevoke,
		PolicyActivate, EndpointSecretsManage, VettedCommandsManage, NotificationsManage,
		BrewfilesManage, AuditExport, SBOMExport, SBOMVerifierMetadata, IdentityManage, RemediationManage, ManageADECredential)
}

// OwnerAssigned is presentation only: a derived difference, never assignment
// authority. The future assignment service must still check actor-set subset
// under the role lock, even while this set is empty for the current presets.
func OwnerAssigned() CapabilitySet {
	set := capabilitySet()
	admin := Preset(Admin)
	for _, capability := range Grantable().Values() {
		if !admin.Has(capability) {
			set.held[capability] = struct{}{}
		}
	}
	return set
}

func capabilitySet(capabilities ...Capability) CapabilitySet {
	set := CapabilitySet{held: make(map[Capability]struct{}, len(capabilities))}
	for _, capability := range capabilities {
		set.held[capability] = struct{}{}
	}
	return set
}

// Values returns a sorted copy; neither the map nor its iteration order leaks.
func (set CapabilitySet) Values() []Capability {
	values := make([]Capability, 0, len(set.held))
	for capability := range set.held {
		values = append(values, capability)
	}
	slices.Sort(values)
	return values
}
