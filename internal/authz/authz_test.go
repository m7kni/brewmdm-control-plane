package authz_test

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestConsoleCapabilitiesMatchTheFrozenRoleMatrix(t *testing.T) {
	t.Parallel()
	fleetRingRead := authz.FleetRingRead
	fleetRingManage := authz.FleetRingManage
	endpointUpdateRead := authz.EndpointUpdateRead
	endpointUpdateManage := authz.EndpointUpdateManage

	administrative := []authz.Capability{
		authz.FleetConfigExport, authz.FleetConfigPlan, authz.FleetConfigApply,
		authz.FleetRead, authz.VulnerabilitiesRead, authz.FleetMetadataRead, authz.FleetMetadataManage, authz.FleetMetadataRedact,
		authz.DeviceGroupsRead, authz.DeviceGroupsManage,
		fleetRingRead, fleetRingManage, endpointUpdateRead, endpointUpdateManage, authz.DeviceApprove, authz.DeviceRevoke,
		authz.OperationsRead, authz.OperationsCreate, authz.OperationsCancel, authz.SoftwareManage,
		authz.PolicyRead, authz.PolicyActivate,
		authz.AccessRead, authz.AccessMutate,
		authz.GovernanceRead, authz.GovernanceMutate,
		authz.CatalogueRequestsRead, authz.CatalogueRequestsManage,
		authz.ReportsRead, authz.ReportsManage,
		authz.BrewConfigurationRead, authz.BrewConfigurationManage,
		authz.CommandsRead, authz.CommandsRun,
		authz.CustomAttributesRead, authz.CustomAttributesManage,
		authz.EndpointSecretsManage, authz.ConformanceRead, authz.DiagnosticsManage, authz.VettedCommandsManage,
		authz.NotificationsManage, authz.BrewfilesManage, authz.AuditExport, authz.SBOMExport, authz.SBOMVerifierMetadata, authz.IdentityManage, authz.RemediationManage, authz.ManageADECredential,
		authz.MDMLostModeManage, authz.MDMLocationRead, authz.MDMRemoteOperations, authz.MDMEnrolmentLinksManage,
		authz.DeviceDestructive, authz.DeviceSecretsReveal,
		authz.AuditRead, authz.VettedCommandsRun, authz.MDMCommandsCancel,
		authz.ScriptsManage, authz.ScriptsRun,
	}
	tests := []struct {
		role authz.Role
		want []authz.Capability
	}{
		{authz.Owner, administrative},
		{authz.Admin, administrative},
		{authz.Operator, []authz.Capability{
			authz.FleetRead, authz.VulnerabilitiesRead, authz.FleetMetadataRead, authz.FleetMetadataManage, authz.DeviceGroupsRead,
			authz.OperationsRead, authz.OperationsCreate, authz.OperationsCancel,
			authz.PolicyRead,
			authz.BrewConfigurationRead,
			authz.CommandsRead, authz.CommandsRun,
			authz.CustomAttributesRead,
			authz.ConformanceRead,
			authz.MDMRemoteOperations,
			authz.ScriptsRun,
		}},
		{authz.Auditor, []authz.Capability{
			authz.FleetRead, authz.VulnerabilitiesRead, authz.FleetMetadataRead, authz.DeviceGroupsRead,
			fleetRingRead, endpointUpdateRead, authz.OperationsRead, authz.PolicyRead,
			authz.AccessRead, authz.GovernanceRead,
			authz.CatalogueRequestsRead, authz.ReportsRead,
			authz.BrewConfigurationRead,
			authz.CommandsRead, authz.CustomAttributesRead,
			authz.ConformanceRead,
			authz.AuditRead,
		}},
	}

	for _, test := range tests {
		test := test
		t.Run(string(test.role), func(t *testing.T) {
			t.Parallel()
			got := authz.Capabilities(test.role)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("Capabilities(%q) = %#v, want %#v", test.role, got, test.want)
			}
			preset := authz.Preset(test.role)
			for _, capability := range allFrozenCapabilities(fleetRingRead, fleetRingManage, endpointUpdateRead, endpointUpdateManage) {
				want := containsCapability(test.want, capability)
				if got := preset.Has(capability); got != want {
					t.Fatalf("Preset(%q).Has(%q) = %v, want %v", test.role, capability, got, want)
				}
				if got := authz.Allows(test.role, capability); got != want {
					t.Fatalf("Allows(%q, %q) = %v, want %v", test.role, capability, got, want)
				}
			}
		})
	}

	if got := authz.Capabilities(authz.Role("unknown")); got != nil {
		t.Fatalf("Capabilities(unknown) = %#v, want nil", got)
	}
}

func allFrozenCapabilities(fleetRingRead, fleetRingManage, endpointUpdateRead, endpointUpdateManage authz.Capability) []authz.Capability {
	return []authz.Capability{
		authz.FleetRead, authz.VulnerabilitiesRead, authz.FleetMetadataRead, authz.FleetMetadataManage, authz.FleetMetadataRedact,
		authz.DeviceGroupsRead, authz.DeviceGroupsManage,
		fleetRingRead, fleetRingManage, endpointUpdateRead, endpointUpdateManage, authz.DeviceApprove, authz.DeviceRevoke,
		authz.OperationsRead, authz.OperationsCreate, authz.OperationsCancel, authz.SoftwareManage,
		authz.PolicyRead, authz.PolicyActivate,
		authz.AccessRead, authz.AccessMutate,
		authz.GovernanceRead, authz.GovernanceMutate,
		authz.CatalogueRequestsRead, authz.CatalogueRequestsManage,
		authz.ReportsRead, authz.ReportsManage,
		authz.BrewConfigurationRead, authz.BrewConfigurationManage,
		authz.CommandsRead, authz.CommandsRun,
		authz.CustomAttributesRead, authz.CustomAttributesManage,
		authz.EndpointSecretsManage, authz.ConformanceRead, authz.DiagnosticsManage, authz.VettedCommandsManage,
		authz.NotificationsManage, authz.BrewfilesManage, authz.AuditExport, authz.SBOMExport, authz.SBOMVerifierMetadata, authz.IdentityManage, authz.RemediationManage, authz.ManageADECredential,
		authz.FleetConfigExport, authz.FleetConfigPlan, authz.FleetConfigApply,
		authz.MDMLostModeManage, authz.MDMLocationRead, authz.MDMRemoteOperations,
		authz.DeviceDestructive, authz.DeviceSecretsReveal, authz.MDMCommandsCancel, authz.MDMEnrolmentLinksManage,
		authz.AuditRead, authz.VettedCommandsRun,
		authz.ScriptsManage, authz.ScriptsRun,
	}
}

// Issue #84 (step 03 of roles-and-scoped-access): Owner and Admin hold
// software.manage as presets, and custom roles may explicitly receive it when
// fleet.read is also granted. Reserved content checks stay on Owner and Admin.
func TestSoftwareManageIsGrantableWithFleetReadPrerequisite(t *testing.T) {
	t.Parallel()
	for role, want := range map[authz.Role]bool{authz.Owner: true, authz.Admin: true, authz.Operator: false, authz.Auditor: false} {
		if got := authz.Allows(role, authz.SoftwareManage); got != want {
			t.Fatalf("Allows(%q, software.manage) = %v, want %v", role, got, want)
		}
	}
	if !authz.Grantable().Has(authz.SoftwareManage) || authz.PresetOnly().Has(authz.SoftwareManage) || authz.OwnerReserved().Has(authz.SoftwareManage) {
		t.Fatal("software.manage must be explicitly grantable")
	}
	if authz.CheckImplications([]authz.Capability{authz.SoftwareManage}) == nil {
		t.Fatal("software.manage without fleet.read was admitted")
	}
	if err := authz.CheckImplications([]authz.Capability{authz.SoftwareManage, authz.FleetRead}); err != nil {
		t.Fatalf("software.manage with fleet.read was refused: %v", err)
	}
	if authz.EffectiveCustomRoleSet([]string{string(authz.SoftwareManage)}).Has(authz.SoftwareManage) {
		t.Fatal("an incomplete custom role without fleet.read must not convey software.manage")
	}
	if !authz.EffectiveCustomRoleSet([]string{string(authz.SoftwareManage), string(authz.FleetRead)}).Has(authz.SoftwareManage) {
		t.Fatal("a complete custom role with fleet.read must convey software.manage")
	}
}

// Issue #84 (step 03 of roles-and-scoped-access): Owner and Admin edit
// diagnostics levels; Auditor reads them through endpoint.update.read; custom
// roles may explicitly receive diagnostics.manage when fleet.read is granted.
func TestDiagnosticsManageIsGrantableWithFleetReadAndAuditorReads(t *testing.T) {
	t.Parallel()
	for role, want := range map[authz.Role]bool{authz.Owner: true, authz.Admin: true, authz.Operator: false, authz.Auditor: false} {
		if got := authz.Allows(role, authz.DiagnosticsManage); got != want {
			t.Fatalf("Allows(%q, diagnostics.manage) = %v, want %v", role, got, want)
		}
	}
	if !authz.Allows(authz.Auditor, authz.EndpointUpdateRead) {
		t.Fatal("Auditor must read diagnostics levels through endpoint.update.read")
	}
	if !authz.Grantable().Has(authz.DiagnosticsManage) || authz.PresetOnly().Has(authz.DiagnosticsManage) || authz.OwnerReserved().Has(authz.DiagnosticsManage) {
		t.Fatal("diagnostics.manage must be explicitly grantable")
	}
	if authz.CheckImplications([]authz.Capability{authz.DiagnosticsManage}) == nil {
		t.Fatal("diagnostics.manage without fleet.read was admitted")
	}
	if err := authz.CheckImplications([]authz.Capability{authz.DiagnosticsManage, authz.FleetRead}); err != nil {
		t.Fatalf("diagnostics.manage with fleet.read was refused: %v", err)
	}
	if authz.EffectiveCustomRoleSet([]string{string(authz.DiagnosticsManage)}).Has(authz.DiagnosticsManage) {
		t.Fatal("an incomplete custom role without fleet.read must not convey diagnostics.manage")
	}
}

// The destructive preset capability belongs to Owner and Admin only. Every
// holder must also hold fleet.read.
func TestDeviceDestructiveIsOwnerAdminAndImpliesFleetRead(t *testing.T) {
	t.Parallel()
	for role, want := range map[authz.Role]bool{authz.Owner: true, authz.Admin: true, authz.Operator: false, authz.Auditor: false} {
		if got := authz.Allows(role, authz.DeviceDestructive); got != want {
			t.Fatalf("Allows(%q, device.destructive) = %v, want %v", role, got, want)
		}
		if err := authz.CheckImplications(authz.Capabilities(role)); err != nil {
			t.Fatalf("%s preset violates the implication rule: %v", role, err)
		}
	}
	if string(authz.DeviceDestructive) != "device.destructive" {
		t.Fatalf("capability name = %q", authz.DeviceDestructive)
	}
	if authz.CheckImplications([]authz.Capability{authz.DeviceDestructive}) == nil {
		t.Fatal("device.destructive without fleet.read was admitted")
	}
	if authz.CheckImplications([]authz.Capability{authz.DeviceDestructive, authz.FleetRead}) != nil {
		t.Fatal("device.destructive with fleet.read was refused")
	}
	if authz.AllowsSession(authz.SessionScope("recovery"), authz.DeviceDestructive) {
		t.Fatal("recovery scope admitted device.destructive")
	}
}

func TestAdminCapabilityGainsKeepOwnerAndServerBoundaries(t *testing.T) {
	t.Parallel()
	want := []authz.Capability{
		authz.DeviceApprove, authz.DeviceRevoke, authz.PolicyActivate, authz.EndpointSecretsManage,
		authz.ManageADECredential, authz.VettedCommandsManage, authz.NotificationsManage,
		authz.BrewfilesManage, authz.IdentityManage, authz.RemediationManage,
		authz.AuditExport, authz.SBOMExport, authz.SBOMVerifierMetadata, authz.ApproveDeviceEnrollment,
	}
	slices.Sort(want)
	if got := authz.AdminCapabilityGains().Values(); !slices.Equal(got, want) {
		t.Fatalf("Admin gains = %v, want %v", got, want)
	}
	for _, capability := range want {
		projected := capability != authz.ApproveDeviceEnrollment
		if authz.SessionProjectedCapability(capability) != projected || authz.PresetOnly().Has(capability) != projected {
			t.Errorf("%s: expected projected preset-only = %t", capability, projected)
		}
		if authz.CustomRoleSet([]string{string(capability)}).Has(capability) || authz.AllowsSession("recovery", capability) {
			t.Errorf("custom role or recovery scope admitted %s", capability)
		}
		for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor, authz.Custom} {
			admin := role == authz.Owner || role == authz.Admin
			if authz.Allows(role, capability) != admin || authz.Preset(role).Has(capability) != admin {
				t.Errorf("%s: expected %s = %t", role, capability, admin)
			}
		}
	}
	if !slices.Equal(authz.StructuralOwnerPresets(), []authz.Role{authz.Owner}) || !authz.IsStructuralOwner(authz.Owner) || authz.IsStructuralOwner(authz.Admin) {
		t.Fatal("feature parity must not confer ownership")
	}
}

func TestDeviceMetadataAndGroupCapabilitiesRemainLeastPrivilege(t *testing.T) {
	t.Parallel()

	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		if !authz.Allows(role, authz.FleetMetadataRead) || !authz.Allows(role, authz.DeviceGroupsRead) {
			t.Fatalf("%s lost required metadata/group read authority", role)
		}
	}
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator} {
		if !authz.Allows(role, authz.FleetMetadataManage) {
			t.Fatalf("%s lost approved metadata mutation authority", role)
		}
	}
	if authz.Allows(authz.Auditor, authz.FleetMetadataManage) || authz.Allows(authz.Operator, authz.FleetMetadataRedact) || authz.Allows(authz.Auditor, authz.FleetMetadataRedact) {
		t.Fatal("metadata mutation/redaction authority widened")
	}
	for _, role := range []authz.Role{authz.Owner, authz.Admin} {
		if !authz.Allows(role, authz.FleetMetadataRedact) || !authz.Allows(role, authz.DeviceGroupsManage) {
			t.Fatalf("%s lost approved redaction/group mutation authority", role)
		}
	}
	if authz.Allows(authz.Operator, authz.DeviceGroupsManage) || authz.Allows(authz.Auditor, authz.DeviceGroupsManage) {
		t.Fatal("group mutation authority widened")
	}
}

func containsCapability(capabilities []authz.Capability, want authz.Capability) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}

func TestRolesHaveClosedLeastPrivilegeCapabilities(t *testing.T) {
	t.Parallel()

	tests := []struct {
		role       authz.Role
		capability authz.Capability
		allowed    bool
	}{
		{authz.Owner, authz.ApproveDeviceEnrollment, true},
		{authz.Admin, authz.ApproveDeviceEnrollment, true},
		{authz.Operator, authz.AuditRead, false},
		{authz.Auditor, authz.AuditRead, true},
		{authz.Auditor, authz.AccessMutate, false},
		{authz.Owner, authz.PolicyActivate, true},
		// Device-secret reveal: Owner and Admin presets only.
		{authz.Owner, authz.DeviceSecretsReveal, true},
		{authz.Admin, authz.DeviceSecretsReveal, true},
		{authz.Operator, authz.DeviceSecretsReveal, false},
		{authz.Auditor, authz.DeviceSecretsReveal, false},
	}
	for _, tt := range tests {
		t.Run(string(tt.role)+"/"+string(tt.capability), func(t *testing.T) {
			t.Parallel()
			if got := authz.Allows(tt.role, tt.capability); got != tt.allowed {
				t.Fatalf("Allows(%q, %q) = %v, want %v", tt.role, tt.capability, got, tt.allowed)
			}
		})
	}
}

func TestAuditorEndpointUpdateAuthorityIsReadOnly(t *testing.T) {
	t.Parallel()

	if !authz.Allows(authz.Auditor, authz.EndpointUpdateRead) {
		t.Fatal("Auditor cannot read endpoint update releases")
	}
	for _, capability := range []authz.Capability{authz.EndpointUpdateManage, authz.FleetRingManage} {
		if authz.Allows(authz.Auditor, capability) {
			t.Fatalf("Auditor received mutation capability %q", capability)
		}
	}
}

func TestFreshnessIsStrictlyBeforeTheBoundary(t *testing.T) {
	t.Parallel()

	const window = time.Duration(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) * time.Second
	if authz.FreshnessWindow != window {
		t.Fatalf("freshness window = %s, want protocol lifetime %s", authz.FreshnessWindow, window)
	}
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	if authz.IsFresh(now.Add(-window), now) {
		t.Fatal("IsFresh() accepted equality at the stale boundary")
	}
	if !authz.IsFresh(now.Add(-window+time.Nanosecond), now) {
		t.Fatal("IsFresh() rejected a proof inside the freshness window")
	}
}

func TestCanEraseDeviceDataAdmitsOnlyBuiltInOwnerAndAdmin(t *testing.T) {
	t.Parallel()

	for _, allowed := range []authz.Role{authz.Owner, authz.Admin} {
		if !authz.CanEraseDeviceData(allowed) {
			t.Fatalf("CanEraseDeviceData(%q) = false, want true", allowed)
		}
	}
	for _, denied := range []authz.Role{authz.Operator, authz.Auditor, authz.Custom, authz.Role("")} {
		if authz.CanEraseDeviceData(denied) {
			t.Fatalf("CanEraseDeviceData(%q) = true, want false", denied)
		}
	}
}

func TestRetiredAuthenticatorCapabilityIsInvalid(t *testing.T) {
	t.Parallel()

	const retired authz.Capability = "manage_authenticators"
	if authz.ValidCapability(retired) {
		t.Fatalf("retired capability %q remains valid", retired)
	}
	if authz.SingleCapability(retired).Has(retired) {
		t.Fatal("retired capability grants delegated authority")
	}
	if got := authz.CapabilitySetOf(retired, authz.FleetRead).Values(); !slices.Equal(got, []authz.Capability{authz.FleetRead}) {
		t.Fatalf("authority set = %v, want [fleet.read]", got)
	}
}

func TestRecoveryScopedSessionsHoldNoAuthority(t *testing.T) {
	t.Parallel()

	for _, capability := range []authz.Capability{authz.ManageAuthenticators, authz.ApproveDeviceEnrollment, authz.PolicyActivate, authz.AccessMutate, authz.AuditRead} {
		if authz.AllowsSession(authz.SessionScope("recovery"), capability) {
			t.Fatalf("recovery scope received capability %q", capability)
		}
	}
}

// Owner and Admin hold apply only so their fresh session can mint an apply token;
// no browser route accepts it, so code apply stays on the scoped token path.
func TestFleetConfigCapabilitiesRequireOwnerOrAdminBrowserAuthority(t *testing.T) {
	t.Parallel()

	for _, capability := range []authz.Capability{authz.FleetConfigExport, authz.FleetConfigPlan, authz.FleetConfigApply} {
		if !authz.ValidCapability(capability) {
			t.Fatalf("token capability %q is outside the closed vocabulary", capability)
		}
		for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
			want := role == authz.Owner || role == authz.Admin
			if authz.Allows(role, capability) != want {
				t.Fatalf("browser role %q capability %q: want allowed=%t", role, capability, want)
			}
		}
	}
}

// BMC-0355: device-secrets.reveal is projected to the console session of the
// Owner and Admin presets only. Operator and Auditor sessions never carry it,
// and projecting it changes nobody's server-side authority.
func TestDeviceSecretsRevealIsProjectedToOwnerAndAdminOnly(t *testing.T) {
	t.Parallel()
	for role, want := range map[authz.Role]bool{authz.Owner: true, authz.Admin: true, authz.Operator: false, authz.Auditor: false} {
		if got := containsCapability(authz.Capabilities(role), authz.DeviceSecretsReveal); got != want {
			t.Fatalf("Capabilities(%q) carries device-secrets.reveal = %v, want %v", role, got, want)
		}
		if got := authz.Allows(role, authz.DeviceSecretsReveal); got != want {
			t.Fatalf("Allows(%q, device-secrets.reveal) = %v, want %v", role, got, want)
		}
	}
	if string(authz.DeviceSecretsReveal) != "device-secrets.reveal" {
		t.Fatalf("capability name = %q", authz.DeviceSecretsReveal)
	}
}
