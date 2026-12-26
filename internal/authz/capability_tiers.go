package authz

import "slices"

// Grantable is the closed vocabulary that a custom role may hold.
// It is explicit, not derived from Admin: adding an administrative capability
// to a preset must never silently make it grantable.
func Grantable() CapabilitySet {
	return capabilitySet(
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, FleetMetadataManage, FleetMetadataRedact,
		DeviceGroupsRead, DeviceGroupsManage, FleetRingRead, FleetRingManage, EndpointUpdateRead, EndpointUpdateManage,
		OperationsRead, OperationsCreate, OperationsCancel, SoftwareManage, PolicyRead, AccessRead, GovernanceRead,
		CatalogueRequestsRead, CatalogueRequestsManage, ReportsRead, ReportsManage,
		BrewConfigurationRead, BrewConfigurationManage, CommandsRead, CommandsRun,
		CustomAttributesRead, CustomAttributesManage, ConformanceRead, DiagnosticsManage,
		MDMLostModeManage, MDMLocationRead, DeviceSecretsReveal, MDMCommandsCancel,
		AuditRead, VettedCommandsRun, DeviceDestructive, ScriptsManage, ScriptsRun,
	)
}

// GrantablePrerequisites returns a detached copy of the editor requirements.
// CheckImplications remains authoritative when a role is saved.
func GrantablePrerequisites() map[Capability][]Capability {
	grantable := Grantable()
	result := make(map[Capability][]Capability)
	for capability, required := range impliedReads {
		if grantable.Has(capability) {
			result[capability] = slices.Clone(required)
		}
	}
	return result
}

// PresetOnly cannot appear in custom roles, even though Admin holds it.
// Fleet configuration stays preset-only: an apply writes groups, profile
// assignments and ADE definitions in one step. Reserved profile imports,
// reusable data files and code-bearing declarations check AdministrativePresets
// separately from SoftwareManage.
func PresetOnly() CapabilitySet {
	return capabilitySet(AccessMutate, GovernanceMutate, MDMRemoteOperations, MDMEnrolmentLinksManage,
		FleetConfigExport, FleetConfigPlan, FleetConfigApply,
		DeviceApprove, DeviceRevoke,
		PolicyActivate, EndpointSecretsManage, VettedCommandsManage, NotificationsManage,
		BrewfilesManage, AuditExport, SBOMExport, SBOMVerifierMetadata, IdentityManage, RemediationManage, ManageADECredential)
}

// OwnerReserved is empty: Owner-only actions require the actual Owner preset,
// not a capability that an administrative role could inherit.
func OwnerReserved() CapabilitySet { return capabilitySet() }

// AdminCapabilityGains records the fixed release delta, including server-only
// enrolment approval. Never infer historical gains from today's preset tiers.
func AdminCapabilityGains() CapabilitySet {
	return capabilitySet(DeviceApprove, DeviceRevoke, PolicyActivate, EndpointSecretsManage,
		VettedCommandsManage, NotificationsManage, BrewfilesManage, AuditExport, SBOMExport,
		SBOMVerifierMetadata, IdentityManage, RemediationManage, ManageADECredential, ApproveDeviceEnrollment)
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
