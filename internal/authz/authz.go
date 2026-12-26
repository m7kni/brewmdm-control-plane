// Package authz owns the closed human-role and session-scope authorization
// decision. It contains no HTTP or persistence authority.
package authz

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type Role string

const (
	Owner    Role = "owner"
	Admin    Role = "admin"
	Operator Role = "operator"
	Auditor  Role = "auditor"
)

type Capability string

const (
	AuditRead               Capability = "audit.read"
	ManageAuthenticators    Capability = "manage_authenticators" // Retired: no session scope or role admits it.
	ApproveDeviceEnrollment Capability = "approve_device_enrollment"
	FleetRead               Capability = "fleet.read"
	VulnerabilitiesRead     Capability = "vulnerabilities.read"
	FleetMetadataRead       Capability = "fleet.metadata.read"
	FleetMetadataManage     Capability = "fleet.metadata.manage"
	FleetMetadataRedact     Capability = "fleet.metadata.redact"
	DeviceGroupsRead        Capability = "device-groups.read"
	DeviceGroupsManage      Capability = "device-groups.manage"
	FleetRingRead           Capability = "fleet.ring.read"
	FleetRingManage         Capability = "fleet.ring.manage"
	EndpointUpdateRead      Capability = "endpoint.update.read"
	EndpointUpdateManage    Capability = "endpoint.update.manage"
	DeviceApprove           Capability = "device.approve"
	DeviceRevoke            Capability = "device.revoke"
	OperationsRead          Capability = "operations.read"
	OperationsCreate        Capability = "operations.create"
	OperationsCancel        Capability = "operations.cancel"
	// SoftwareManage delegates fleet-wide package catalogue management,
	// caller-supplied application package delivery and Homebrew tap creation
	// or changes. Profile imports, protected replacements, reusable data files
	// and code-bearing declarations additionally require AdministrativePresets.
	SoftwareManage          Capability = "software.manage"
	PolicyRead              Capability = "policy.read"
	PolicyActivate          Capability = "policy.activate"
	AccessRead              Capability = "access.read"
	AccessMutate            Capability = "access.mutate"
	GovernanceRead          Capability = "governance.read"
	GovernanceMutate        Capability = "governance.mutate"
	CatalogueRequestsRead   Capability = "catalogue.requests.read"
	CatalogueRequestsManage Capability = "catalogue.requests.manage"
	ReportsRead             Capability = "reports.read"
	ReportsManage           Capability = "reports.manage"
	BrewConfigurationRead   Capability = "brew-configuration.read"
	BrewConfigurationManage Capability = "brew-configuration.manage"
	CommandsRead            Capability = "commands.read"
	CommandsRun             Capability = "commands.run"
	CustomAttributesRead    Capability = "custom-attributes.read"
	CustomAttributesManage  Capability = "custom-attributes.manage"
	EndpointSecretsManage   Capability = "endpoint-secrets.manage"
	ConformanceRead         Capability = "conformance.read"
	DiagnosticsManage       Capability = "diagnostics.manage"
	VettedCommandsRun       Capability = "vetted-commands.run"
	VettedCommandsManage    Capability = "vetted-commands.manage"
	NotificationsManage     Capability = "notifications.manage"
	BrewfilesManage         Capability = "brewfiles.manage"
	AuditExport             Capability = "audit.export"
	SBOMExport              Capability = "sbom.export"
	SBOMVerifierMetadata    Capability = "sbom.verifier-metadata.export"
	IdentityManage          Capability = "identity.manage"
	RemediationManage       Capability = "remediation.manage"
	ManageADECredential     Capability = "mdm.ade.manage" // #nosec G101 -- public authorization identifier, not a credential.
	MDMLostModeManage       Capability = "mdm.lost-mode.manage"
	MDMLocationRead         Capability = "mdm.location.read"
	// MDMRemoteOperations admits remote operations for the built-in device
	// management presets. Commands that disrupt availability or change access
	// also require DeviceDestructive and the session's step-up proof.
	MDMRemoteOperations Capability = "mdm.remote-operations"
	// DeviceSecretsReveal gates device secret reveals and managed administrator
	// password rotation. Local admin password and Activation Lock bypass code
	// reveals follow device scope; FileVault recovery key reveal remains
	// fleet-wide. Each operation checks its own session proof.
	DeviceSecretsReveal Capability = "device-secrets.reveal"
	FleetConfigExport   Capability = "fleet-config:export"
	FleetConfigPlan     Capability = "fleet-config:plan"
	FleetConfigApply    Capability = "fleet-config:apply"
	// DeviceDestructive gates the MDM Lock, Erase and ClearPasscode commands
	// with typed confirmation and audit. The serving composition also checks
	// the shared step-up window. It implies fleet.read.
	DeviceDestructive Capability = "device.destructive"
	// MDMCommandsCancel withdraws pending MDM deliveries without issuing a device command.
	MDMCommandsCancel Capability = "device.commands.cancel"
	// MDMEnrolmentLinksManage issues and revokes links, not Owner profile downloads or agent claims.
	MDMEnrolmentLinksManage Capability = "mdm.enrolment-links.manage"
	// ScriptsManage writes, approves, assigns and archives administrator scripts.
	ScriptsManage Capability = "scripts.manage"
	// ScriptsRun reads the script library and its runs, and runs a revision
	// that a ScriptsManage holder has approved. It opens no saved Homebrew check.
	ScriptsRun Capability = "scripts.run"
)

var capabilitiesByRole = map[Role][]Capability{
	Owner: {
		FleetConfigExport, FleetConfigPlan, FleetConfigApply,
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, FleetMetadataManage, FleetMetadataRedact, DeviceGroupsRead, DeviceGroupsManage,
		FleetRingRead, FleetRingManage, EndpointUpdateRead, EndpointUpdateManage, DeviceApprove, DeviceRevoke,
		OperationsRead, OperationsCreate, OperationsCancel, SoftwareManage,
		PolicyRead, PolicyActivate,
		AccessRead, AccessMutate,
		GovernanceRead, GovernanceMutate,
		CatalogueRequestsRead, CatalogueRequestsManage,
		ReportsRead, ReportsManage,
		BrewConfigurationRead, BrewConfigurationManage,
		CommandsRead, CommandsRun,
		CustomAttributesRead, CustomAttributesManage,
		EndpointSecretsManage, ConformanceRead, DiagnosticsManage, VettedCommandsManage,
		NotificationsManage, BrewfilesManage, AuditExport, SBOMExport, SBOMVerifierMetadata, IdentityManage, RemediationManage, ManageADECredential,
		MDMLostModeManage, MDMLocationRead, MDMRemoteOperations, MDMEnrolmentLinksManage,
		DeviceDestructive, DeviceSecretsReveal, AuditRead, VettedCommandsRun, MDMCommandsCancel,
		ScriptsManage, ScriptsRun,
	},
	Admin: {
		FleetConfigExport, FleetConfigPlan, FleetConfigApply,
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, FleetMetadataManage, FleetMetadataRedact, DeviceGroupsRead, DeviceGroupsManage,
		FleetRingRead, FleetRingManage, EndpointUpdateRead, EndpointUpdateManage,
		OperationsRead, OperationsCreate, OperationsCancel, SoftwareManage,
		PolicyRead,
		AccessRead, AccessMutate,
		GovernanceRead, GovernanceMutate,
		CatalogueRequestsRead, CatalogueRequestsManage,
		ReportsRead, ReportsManage,
		BrewConfigurationRead, BrewConfigurationManage,
		CommandsRead, CommandsRun,
		CustomAttributesRead, CustomAttributesManage,
		ConformanceRead, DiagnosticsManage,
		MDMLostModeManage, MDMLocationRead, MDMRemoteOperations, MDMEnrolmentLinksManage,
		DeviceDestructive, DeviceSecretsReveal, AuditRead, VettedCommandsRun, MDMCommandsCancel,
		ScriptsManage, ScriptsRun,
	},
	Operator: {
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, FleetMetadataManage, DeviceGroupsRead,
		OperationsRead, OperationsCreate, OperationsCancel,
		PolicyRead,
		BrewConfigurationRead,
		CommandsRead, CommandsRun,
		CustomAttributesRead,
		ConformanceRead,
		MDMRemoteOperations,
		ScriptsRun,
	},
	Auditor: {
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, DeviceGroupsRead, FleetRingRead, EndpointUpdateRead, OperationsRead, PolicyRead,
		AccessRead, GovernanceRead,
		CatalogueRequestsRead, ReportsRead,
		BrewConfigurationRead,
		CommandsRead, CustomAttributesRead,
		ConformanceRead, AuditRead,
	},
}

// Capabilities returns the role's console capabilities in stable navigation
// order. The returned slice is a copy so callers cannot mutate the matrix.
// HTTP handlers must still authorize from their server-side role lookup; the
// browser session projection is presentation metadata, not authority.
func Capabilities(role Role) []Capability {
	capabilities, ok := capabilitiesByRole[role]
	if !ok {
		return nil
	}
	return append([]Capability(nil), capabilities...)
}

// SessionCapabilityNames generates the closed browser-session enum from the
// canonical preset projections. Server-only and recovery atoms are excluded.
// The sorted copy is stable and cannot mutate a preset.
func SessionCapabilityNames() []string {
	held := make(map[string]struct{})
	for _, capabilities := range capabilitiesByRole {
		for _, capability := range capabilities {
			held[string(capability)] = struct{}{}
		}
	}
	names := make([]string, 0, len(held))
	for name := range held {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// SessionScope is the scope stored on a browser session. Only the general scope
// carries authority; a row of any other scope is refused.
type SessionScope string

const GeneralSession SessionScope = "general"

const FreshnessWindow = time.Duration(browserauth.BrowserAuthFreshAuthenticationLifetimeSeconds) * time.Second

func ValidRole(role Role) bool {
	switch role {
	case Owner, Admin, Operator, Auditor:
		return true
	default:
		return false
	}
}

func ValidCapability(capability Capability) bool {
	switch capability {
	case AuditRead, VettedCommandsRun, ManageAuthenticators, ApproveDeviceEnrollment, ManageADECredential,
		FleetRead, VulnerabilitiesRead, FleetMetadataRead, FleetMetadataManage, FleetMetadataRedact, DeviceGroupsRead, DeviceGroupsManage,
		FleetRingRead, FleetRingManage, EndpointUpdateRead, EndpointUpdateManage, DeviceApprove, DeviceRevoke, OperationsRead, OperationsCreate, OperationsCancel, SoftwareManage,
		PolicyRead, PolicyActivate, AccessRead, AccessMutate, GovernanceRead, GovernanceMutate,
		CatalogueRequestsRead, CatalogueRequestsManage, ReportsRead, ReportsManage, BrewConfigurationRead, BrewConfigurationManage,
		CommandsRead, CommandsRun, CustomAttributesRead, CustomAttributesManage,
		EndpointSecretsManage, ConformanceRead, DiagnosticsManage, VettedCommandsManage,
		NotificationsManage, BrewfilesManage, AuditExport, SBOMExport, SBOMVerifierMetadata, IdentityManage, RemediationManage,
		FleetConfigExport, FleetConfigPlan, FleetConfigApply, MDMLostModeManage, MDMLocationRead, DeviceSecretsReveal,
		DeviceDestructive, MDMRemoteOperations, MDMCommandsCancel, MDMEnrolmentLinksManage,
		ScriptsManage, ScriptsRun:
		return true
	default:
		return false
	}
}

func Allows(role Role, capability Capability) bool {
	if !ValidRole(role) || !ValidCapability(capability) {
		return false
	}
	for _, granted := range capabilitiesByRole[role] {
		if granted == capability {
			return true
		}
	}
	// The unprojected enrolment atom retains precisely its pre-fold authority.
	// In particular, Owner does not implicitly acquire recovery authority.
	switch capability {
	case ApproveDeviceEnrollment:
		return role == Owner
	default:
		return false
	}
}

// impliedReads is the implication rule: a set that holds the key capability
// must also hold every listed read. A role save that breaks it is refused,
// never silently widened.
var impliedReads = map[Capability][]Capability{
	FleetMetadataManage:     {FleetMetadataRead},
	FleetMetadataRedact:     {FleetMetadataRead},
	DeviceGroupsManage:      {DeviceGroupsRead},
	FleetRingManage:         {FleetRingRead},
	EndpointUpdateManage:    {EndpointUpdateRead},
	OperationsCreate:        {OperationsRead},
	OperationsCancel:        {OperationsRead},
	SoftwareManage:          {FleetRead},
	CatalogueRequestsManage: {CatalogueRequestsRead},
	ReportsManage:           {ReportsRead},
	BrewConfigurationManage: {BrewConfigurationRead},
	CommandsRun:             {CommandsRead},
	CustomAttributesManage:  {CustomAttributesRead},
	VettedCommandsRun:       {CommandsRead},
	DeviceDestructive:       {FleetRead},
	DeviceSecretsReveal:     {FleetRead},
	DiagnosticsManage:       {FleetRead},
	MDMRemoteOperations:     {FleetRead},
	MDMCommandsCancel:       {FleetRead},
	ScriptsManage:           {ScriptsRun, FleetRead},
	ScriptsRun:              {FleetRead},
}

// ErrImplicationUnsatisfied reports a capability set that holds a capability
// without the read it requires.
var ErrImplicationUnsatisfied = errors.New("capability set is missing an implied read")

// CheckImplications checks only the read prerequisites listed in impliedReads
// for capabilities in set. It does not validate capability names or role presets.
func CheckImplications(set []Capability) error {
	held := make(map[Capability]bool, len(set))
	for _, capability := range set {
		held[capability] = true
	}
	for _, capability := range set {
		for _, read := range impliedReads[capability] {
			if !held[read] {
				return fmt.Errorf("%w: %s requires %s", ErrImplicationUnsatisfied, capability, read)
			}
		}
	}
	return nil
}

func AllowsSession(scope SessionScope, capability Capability) bool {
	return scope == GeneralSession && capability != ManageAuthenticators && ValidCapability(capability)
}

// IsFresh is intentionally strict: equality is stale. PostgreSQL time must be
// supplied by the transaction which authorizes the sensitive operation.
func IsFresh(provedAt, now time.Time) bool {
	if provedAt.IsZero() || now.IsZero() || provedAt.After(now) {
		return false
	}
	return now.Sub(provedAt) < FreshnessWindow
}

// IsStructuralOwner reports whether role is the Owner preset, the one structural
// Owner predicate. The console's ownerAuthority session member is this answer.
func IsStructuralOwner(role Role) bool { return role == Owner }

// StructuralOwnerPresets returns the closed preset slice for structural Owner
// operations.
func StructuralOwnerPresets() []Role { return []Role{Owner} }

// AdministrativePresets returns the built-in Owner and Admin presets for
// operations reserved to administrative roles.
func AdministrativePresets() []Role { return []Role{Owner, Admin} }

// SessionProjectedCapability reports whether capability belongs to the browser
// session projection enum (excluding server-only and retired atoms).
func SessionProjectedCapability(capability Capability) bool {
	return slices.Contains(SessionCapabilityNames(), string(capability))
}

// CanIssueAgentGrant reports whether role may issue and back a full agent
// credential: active Owner and Admin presets only, never Operator, Auditor or
// custom roles.
func CanIssueAgentGrant(role Role) bool { return slices.Contains(AdministrativePresets(), role) }

// CanEraseDeviceData reports whether role is a built-in Owner or Admin preset
// permitted to erase a retired or revoked device's collected data (#255).
// Custom roles are excluded. Both RequireFreshOIDCDeviceErasureSession and the
// browser session view's deviceDataErasureAuthority member share this answer.
func CanEraseDeviceData(role Role) bool { return role == Owner || role == Admin }
