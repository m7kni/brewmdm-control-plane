package authz

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

// This file is the BMC-0106 S1a completeness guard (design
// docs/design/custom-rbac-and-sensitive-access-audit.md, section 7 item 0).
// Authority must come from capabilities, not from the role name. The check
// reports every place the role vocabulary is spelt, not only comparisons:
// a role literal in any letter case, an authz role constant under any import
// alias, a package constant whose value is a role (where it is used, in its
// own or another package), and a quoted role inside SQL or console source.
// It scans non-test Go under cmd/ and internal/ (except sqlc outputs), SQL under
// db/queries/ and db/schema/ (function bodies, triggers and CHECK lists
// included), SQL inside Go strings, and the console under web/src/. Each
// place must be listed below with the design row that permits it.
//
// An entry names a file and the enclosing function (or SQL query name, or
// the file for schema and console) plus the exact number of spellings
// there. A new one in an allowlisted place changes the count and fails, and
// so does an entry that no longer matches anything.
//
// Deliberate limits, without go/types: a role reached only through a
// variable (role := authz.Owner is caught where it is assigned, not where the
// variable is compared), and db/migrations, which replay db/schema.
// Split/partial spellings (Sprint("own", "er"), HasPrefix(r, "own"), SQL
// concatenation and console startsWith('own')) are deliberate evasion, not
// vocabulary drift. Dot imports are forbidden by revive's dot-imports rule.
// Mixed-reason entries count vocabulary spellings, not semantic authority:
// a count bump still requires review of each new spelling's reason.

// roleNameSite is one allowlisted place that decides on a role name.
type roleNameSite struct {
	file   string // repository-relative, slash separated
	scope  string // Go: Func or Recv.Func or "<package>"; SQL: query name; console: "<file>"
	count  int
	reason string
}

// Reasons, by design section. Structural rows stay; the console rows are
// the presentation checks S7 removes. S1c removed the report-schedule gate.
const (
	reasonVocabulary       = "authz vocabulary: the role enum and the legacy role switch (section 2.1; S2a folds the legacy names)"
	reasonNativeStepUp     = "native Owner step-up (section 2.3, RequireFreshNativeOwnerSession)"
	reasonOwnerSession     = "command analytics user-origin control (section 2.3, RequireOwnerSession)"
	reasonActivation       = "Homebrew policy activation (section 2.3)"
	reasonFleetApply       = "fleet-config apply (section 2.3)"
	reasonOnboarding       = "onboarding read and dismiss (section 2.3)"
	reasonCohort           = "MDM cohort profile roles and overrides (section 2.3)"
	reasonDisplayName      = "native display names (section 2.3)"
	reasonInvariant        = "Owner invariants: last active Owner (section 2.3)"
	reasonSCIM             = "SCIM cannot grant or mutate an Owner; mapping priority over built-in roles (section 2.3)"
	reasonNotRole          = "not a role: the declaration origin vocabulary also has \"operator\""
	reasonScriptPurpose    = "not a role: the managed-script protocol purpose \"admin\" (#2938)"
	reasonConsoleS7        = "console role-name presentation check (section 3.5); S7 removes it"
	reasonLifecycleS6      = "access lifecycle: Admin may manage only Operator and Auditor (section 2.3); S6 reworks it as the subset check"
	reasonInviteCeilingS6  = "only an Owner may invite an Owner (BMC-0343, slice S0); S6 reworks the ceiling for custom roles"
	reasonProjection       = "role vocabulary projected to the API: OpenAPI enums, list filters, role capability sets (section 2.1; revisit with S4 custom-role model); not authority"
	reasonFleetsim         = "fleet simulator seeds its Owner; a development tool, not request authority"
	reasonNotRoleDB        = "not a role: the test database admin pool label"
	reasonNotRoleLabel     = "not a role: a device-group rule operator label"
	reasonSchemaCheck      = "role CHECK vocabulary on users, invitations and deliveries (section 2.1; S4 custom-role schema)"
	reasonAuditSchema      = "audit event constraint accepting the four built-in roles, restated per fragment (section 2.1; S6 invitation audit vocabulary)"
	reasonConsoleVocab     = "console role vocabulary: type unions, role pickers and labels (section 3.5; S7 reworks)"
	reasonConsoleParser    = "console role vocabulary parser (section 7 item 8 keeps the session parser)"
	reasonPreassignCeiling = "preassignment never grants Owner: an Owner comes only from the configured emergency selector (#1667; #1656 public contracts); a grant ceiling, not request authority"
	reasonAdmissionOwner   = "the just-in-time admission policy write needs an elevated structural Owner (#1667; #1656 public contracts)"
	reasonJITAuditor       = "just-in-time admission assigns only Auditor (#1667 AC1); an assignment, not request authority"
	reasonRotationSource   = "not authority: FileVault rotation requester provenance, owner or schedule (BMC-0441; the gate is RequireFreshNativeOwnerSession)"
)

// roleNameAllowlist holds every section 2.3 row, the role vocabulary itself
// (enums, CHECK lists, audit constraints, OpenAPI projections, console types
// and pickers), places where another vocabulary shares a role word, and the
// transitional sites: the lifecycle and invitation ceilings (S6) and the
// console presentation checks (S7).
var roleNameAllowlist = []roleNameSite{
	{"internal/advisory/nvd_applicability.go", "<package>", 2, "not a role: the NVD API's own `operator` JSON key on configurations and nodes, decoded not decided"},
	{"internal/authz/authz.go", "IsStructuralOwner", 1, "the structural Owner predicate: agent credential issuance and the console's server-issued ownerAuthority session member are this answer (section 3.5)"},
	{"internal/authz/authz.go", "CanEraseDeviceData", 2, "retired app-data erasure requires a built-in Owner or Admin with fresh OIDC proof (#255); shared by RequireFreshOIDCDeviceErasureSession and the session's server-issued deviceDataErasureAuthority member"},
	{"internal/authz/authz.go", "StructuralOwnerPresets", 1, "structural Owner preset slice used by auth.Requirement clauses for Owner-only routes and services (#83)"},
	{"internal/authz/authz.go", "AdministrativePresets", 2, "administrative preset slice (Owner, Admin) used by auth.Requirement clauses (#83)"},

	// Schema fragments, keyed by file. Fragments are append-only, so a new
	// fragment that spells a role fails until it is listed here.
	{"db/schema/000000000020_auth.sql", "<file>", 4, reasonSchemaCheck},
	{"db/schema/000000000030_audit_outbox.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000072_invitations.sql", "<file>", 12, reasonSchemaCheck},
	{"db/schema/000000000077_invitation_email.sql", "<file>", 4, reasonSchemaCheck},
	{"db/schema/000000000115_scim_provisioning.sql", "<file>", 3, reasonSCIM},
	{"db/schema/000000000123_remediation_safety_projections.sql", "<file>", 1, "not a role: operation origin vocabulary also has operator"},
	{"db/schema/000000000150_audit_event_vocabulary.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000187_mdm_bootstrap_alarm.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000194_mdm_profile_removal_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000310_mdm_declaration_operator_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000900_preauthorized_enrollment_authorizations.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000902_mdm_declaration_sync_authority.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000000909_mdm_profile_routing_and_pppc_editor.sql", "<file>", 2, reasonNotRole},
	{"db/schema/000000000985_mdm_status_subscriptions_and_typed_facts.sql", "<file>", 1, reasonNotRole},
	{"db/schema/000000001011_mdm_agent_package.sql", "<file>", 1, reasonNotRole},
	{"db/schema/000000001027_mdm_settings_commands.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001028_mdm_ade_minimum_refusals.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001032_mdm_channel_rebind_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001037_invitation_role_ceiling.sql", "<file>", 15, reasonInviteCeilingS6},
	{"db/schema/000000001039_mdm_activation_lock_bypass.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001040_mdm_destructive_commands.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001049_endpoint_secret_metadata_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001050_sensitive_reveal_burst.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001060_mdm_baseline_bindings.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001065_mdm_declaration_revision_values_read_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001067_mdm_configuration_withdrawal.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001068_inactive_retirement_settings_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001070_mdm_declaration_renamed_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001071_mdm_update_latest_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001080_posture_exceptions.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001081_mdm_service_certificates.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001082_mdm_update_latest_publication.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001083_mdm_recovery_lock_custody.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001085_posture_rule_switches.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001088_posture_ios_update_delay.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001132_posture_macos_update_delay.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001089_mdm_filevault_rotation_producer.sql", "<file>", 3, reasonRotationSource},
	{"db/schema/000000001096_mdm_filevault_rotation_schedule.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001094_mdm_service_certificate_revocations.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001100_posture_notifications.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001102_credential_registration_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001109_mdm_ade_local_admin.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001118_mdm_ade_release_timeout_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001121_invitation_resend.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001133_apple_business.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001137_mdm_application_delivery_requester.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001141_custom_roles.sql", "<file>", 24, reasonSchemaCheck},
	{"db/schema/000000001142_scim_audit_events.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001143_mdm_package_catalogue.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001144_package_taxonomy_override_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001153_mdm_package_catalogue_assignments.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001156_device_directory_assignments.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001169_scim_roleless_users.sql", "<file>", 1, "not authority: the upgrade reconcile excludes Owners (role <> 'owner'); it clears every other SCIM user's role that no group maps, so the mapping stays the only role authority (section 2.3)"},
	{"db/schema/000000001171_runtime_settings.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001174_audit_stream.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001180_oidc_startup_binding.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001195_mdm_self_service.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001198_oidc_provisioning.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001199_custom_role_derivation.sql", "<file>", 4, reasonSchemaCheck},
	{"db/schema/000000001200_device_details.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001202_session_elevation_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001350_device_group_rule_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001360_custom_attribute_publication_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001596_custom_role_audit.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001600_mdm_ade_profile_changes.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001605_mdm_self_service_failure_settlement.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001608_user_enrolment.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001624_oidc_first_owner.sql", "<file>", 9, reasonAuditSchema + "; the other Owner literal closes fresh setup on an ordinary assignment"},
	{"db/schema/000000001643_mdm_command_cancellation.sql", "<file>", 8, reasonAuditSchema},
	{"db/schema/000000001646_mdm_ade_manual_sync.sql", "<file>", 8, reasonAuditSchema + "; unchanged invitation checks inherited from fragment 1643, not manual sync authority"},
	{"db/schema/000000001649_mdm_profile_delivery_retry.sql", "<file>", 8, reasonAuditSchema + "; unchanged invitation checks inherited from fragment 1646, not profile retry authority"},
	{"db/schema/000000001655_mdm_catalogue_retry_and_removals.sql", "<file>", 8, reasonAuditSchema + "; unchanged invitation.created and invitation.accepted data checks inherited from fragment 1649, not catalogue authority"},
	{"db/schema/000000001656_mdm_enrolment_and_library_lifecycle.sql", "<file>", 8, reasonAuditSchema + "; unchanged invitation.created and invitation.accepted data checks inherited from fragment 1655, not enrolment or library authority"},
	{reportRecipientsAuditFragment, "<file>", 8, reasonAuditSchema + "; unchanged invitation.created and invitation.accepted data checks inherited from fragment 1656, not report authority"},
	{fileVaultCatalogueAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation.created and invitation.accepted data checks from fragment 1660, not FileVault or catalogue authority"},
	{administrativeAttributionAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation.created and invitation.accepted data checks from fragment 1660, not administrative route authority"},
	{settingsWriterAttributionAuditFragment, "<file>", 8, reasonAuditSchema + "; the same inherited invitation audit data predicates, not Settings writer authority"},
	{catalogueRetirementAuditFragment, "<file>", 8, reasonAuditSchema + "; the same inherited invitation audit data predicates, not catalogue retirement authority"},
	{groupScopeAuditFragment, "<file>", 8, reasonAuditSchema + "; the same inherited invitation audit data predicates, not group scope, attribute value or risk acceptance authority"},
	{deviceErasureAuditFragment, "<file>", 9, reasonAuditSchema + " (8, the same inherited invitation audit data predicates, not erasure, Settings or install authority); " + reasonRotationSource + " (1)"},
	{managedScriptAuditFragment, "<file>", 8, reasonAuditSchema + " (8, the same inherited invitation audit data predicates, not script, declaration, profile or tag authority)"},
	{backlogBatchAuditFragment, "<file>", 8, reasonAuditSchema + " (8, the same inherited invitation audit data predicates, not grant, beta, app, attachment, CA, notification, compliance, script or enrolment authority)"},
	{enrolmentDeliveryAuditFragment, "<file>", 8, reasonAuditSchema + " (8 inherited invitation audit predicates)"},
	{nativeAssignmentAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1676, not assignment authority"},
	{deviceMessageAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1676, not notice send authority"},
	{logicalNameAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation.created and invitation.accepted data predicates from fragment 1685, not logical name authority"},
	{savedTargetsAuditFragment, "<file>", 8, reasonAuditSchema + "; inherited invitation data predicates, not endpoint command authority"},
	{provenanceAuditFragment, "<file>", 12, reasonAuditSchema + " (8 inherited invitation data literals); four assigned preset values in audit data, not assignment authority"},
	{curatedPolicyAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1698, not catalogue authority"},
	{enrolmentIssuerAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1701, not enrolment issuer authority"},
	{groupedFoundationAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1707, not wave, rollout, layer or Git authority"},
	{appSessionAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1708, not app session or reader authority"},
	{patcherInstallAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1710, not patcher delivery authority"},
	{policySigningKeyAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation data predicates from fragment 1713, not policy signing key authority"},
	{familyChecksAuditFragment, "<file>", 8, reasonAuditSchema + "; the invitation.created and invitation.accepted data rules moved into audit_events_identity_check, pinned below"},
	{licensedSelfServiceFragment, "<file>", 2, "not a role: configuration and activation declaration origins restated from fragment 1695, both checked below"},
	{deliveryAuthorityAuditFragment, "<file>", 8, reasonAuditSchema + "; byte-identical invitation.created and invitation.accepted data predicates from fragment 1686, not delivery authority"},
	{"db/schema/000000001694_delivery_evidence.sql", "<file>", 1, "reader confirmation withdrawal requires an active structural Owner for both session and agent attribution (section 2.3; #4134)"},
	{episodeMaterialFragment, "<file>", 2, "not a role: configuration and activation declaration origins, both checked below"},
	{custodyBatchAuditFragment, "<file>", 9, reasonAuditSchema + " (8, the same inherited invitation audit data predicates, not custody, token, lock, CA, unassignment, hold, scope or route authority); an Owner is always fleet-wide, so a device-group scope marker never restricts one (1, #2927)"},
	{"db/schema/000000001786_access_foundation.sql", "<file>", 4, "release A upgrade snapshot and coverage views preserve the Owner fleet-wide scope invariant (2) and SCIM directory mapping precedence (2); replaced in release B"},

	// Go, keyed by enclosing function.
	{"internal/access/custom_role_change.go", "Service.changeToCustomRole", 1, reasonInvariant},
	{"internal/access/device_scope.go", "queryDormantDeviceScopes", 1, "release A upgrade review identifies stored limits that do not apply to Owners (#85)"},
	{"internal/access/device_scope.go", "Service.SetDeviceGroupScope", 1, "an Owner is always fleet-wide: a device-group scope never applies to one (#2927)"},
	{"internal/access/email_preassignment.go", "canChangeRoleWhileEmailPending", 1, reasonPreassignCeiling},
	{"internal/access/lifecycle_policy.go", "ReadLifecyclePolicy", 5, reasonInvariant + "; the role list is the lifecycle option vocabulary"},
	{"internal/access/preassign.go", "ValidPreassignRequest", 1, reasonPreassignCeiling},
	{"internal/access/service.go", "Service.Mutate", 3, reasonInvariant},
	{"internal/access/service.go", "Service.SetNativeDisplayName", 1, reasonDisplayName},
	{"internal/access/service.go", "Service.apply", 1, "records role provenance, never authority: the directory cannot manage an Owner (#1667)"},
	{"internal/access/service.go", "authorized", 6, reasonLifecycleS6},
	{"internal/access/upgrade_plan.go", "Service.ReplaceLimitedAdmin", 1, "release A upgrade replacement applies only to a limited Admin (#85); authority is checked by RequireFreshOIDCOwnerSession/RequireAgentOwnerGrant"},
	{"internal/access/upgrade_plan.go", "buildRoleAlternatives", 4, reasonProjection + " (Operator and Auditor replacement loss comparisons, #85)"},
	{"internal/access/upgrade_plan.go", "readUpgradePlanTx", 1, "release A upgrade plan reports unresolved limited Admins (#85); read authority is RequireOIDCOwnerSessionRead/RequireAgentOwnerGrant"},
	{"internal/accessread/service.go", "roleCapabilitySets", 4, reasonProjection},
	{"internal/auth/fresh_authority.go", "requireOIDCOwnerSession", 1, "structural Owner under OIDC session authority (#1668), the replacement of the native Owner check"},
	{"internal/auth/owner_invariant.go", "CountActiveOwners", 1, reasonInvariant},
	{"internal/auth/owner_session.go", "RequireOwnerSession", 1, reasonOwnerSession},
	{"internal/authz/authz.go", "<package>", 8, reasonVocabulary},
	{"internal/authz/authz.go", "Allows", 1, reasonVocabulary},
	{"internal/authz/capability_tiers.go", "OwnerAssigned", 1, reasonVocabulary},
	{"internal/authz/authz.go", "ValidRole", 4, reasonVocabulary},
	{"internal/fleetsim/fleet.go", "Fleet.seedOwner", 1, reasonFleetsim},
	{"internal/httpapi/access_lifecycle_routes.go", "addAccessLifecycleOpenAPI", 10, reasonProjection + " (lifecycle 4; preassignment request and answer enums 6)"},
	{"internal/httpapi/operator_openapi.go", "addOperatorOpenAPI", 3, reasonProjection + " (SCIM group mapping enum)"},
	{"internal/httpapi/router.go", "addBrowserSessionOpenAPI", 4, reasonProjection},
	{"internal/httpapi/wave5_openapi.go", "addWaveFiveReadOpenAPI", 21, reasonProjection},
	{"internal/httpapi/wave5_read_routes.go", "waveFiveReadRoutes.userQuery", 4, reasonProjection},
	{"internal/mdm/appconfig/declarative.go", "managedInstall", 1, reasonNotRole},
	{"internal/mdm/builderread/library.go", "operatorDeclarationPredicate", 1, reasonNotRole},
	{"internal/mdm/declarative/standing.go", "standingRefusalCause", 1, reasonNotRole},
	{"internal/managedscript/ingest.go", "parseResult", 1, reasonScriptPurpose},
	{"internal/mdm/cohort/choices.go", "Service.Choices", 1, reasonNotRole},
	{"internal/mdm/cohort/capture_reads.go", "Service.readNativeDeclarations", 2, reasonNotRole},
	{"internal/mdm/cohort/native_conflicts.go", "Service.nativeConfigurationGuard", 1, reasonNotRole},
	{"internal/mdm/cohort/role.go", "requireOwnerRole", 1, reasonCohort},
	{"internal/mdm/cohort/service.go", "Service.publish", 3, reasonCohort + "; exact deadline extensions additionally require Owner/Admin acknowledgement"},
	{"internal/mdm/cohort/withdraw_all.go", "resolveWithdrawalConfiguration", 1, reasonNotRole},
	{"internal/mdm/cohort/snapshot.go", "Service.resolveBody", 1, reasonNotRole},
	{"internal/mdm/cohort_authority.go", "RequireAcceptedCohortAuthorityTx", 1, reasonCohort},
	{"internal/mdm/declarative/asset_revision.go", "PrepareAndSealAssetRevision", 1, reasonNotRole},
	{"internal/mdm/declarative/cohort.go", "PostgresEngine.ReadCohortDeclarationTx", 1, reasonNotRole},
	{"internal/mdm/declarative/display_name.go", "OperatorService.Rename", 1, reasonNotRole},
	{"internal/mdm/declarative/document.go", "OperatorService.ReadProductivityDocument", 1, reasonNotRole},
	{"internal/mdm/declarative/save.go", "PostgresEngine.saveTx", 1, reasonNotRole},
	{"internal/mdm/declarative/save.go", "PostgresEngine.saveTxWithOrigin", 3, reasonNotRole},
	{"internal/mdm/deviceread/filevault_rotation.go", "readerIsOwner", 1, reasonNativeStepUp + "; read-only FileVault rotation, Setup Assistant release and iOS Settings command action offers mirror their existing POSTs' Owner predicate; advisory only, each POST re-proves authority"},
	{"internal/mdm/filevault/rotation/rotation.go", "ownerRequester.record", 1, reasonRotationSource},
	{"internal/mdm/remoteops/remove_management.go", "CanRemoveManagement", 2, "exact RemoveManagement browser intent reserves device.destructive to Owner and Admin under the owner ruling; live step-up is checked separately"},
	{"internal/mdm/updateenforcement/continuity.go", "RequireAcknowledgingRole", 2, "exact update-deadline acknowledgement by live Owner/Admin; ordinary OperationsCreate authority remains required"},
	{"internal/mdm/schema/extensible_sso_editor_generated.go", "<package>", 4, "not a role: Apple Platform SSO local account Admin mode, two help descriptions and two enum values; not BrewMDM authority"},
	{"internal/oidc/admission_http.go", "PostgresAdmission.Set", 1, reasonAdmissionOwner},
	{"internal/oidc/email_preassignment.go", "pendingEmailClaim.consume", 1, reasonPreassignCeiling},
	{"internal/oidc/admission_policy.go", "insertJITUser", 1, reasonJITAuditor},
	{"internal/oidc/emergency.go", "Service.lockOrCreateProtectedOwner", 1, "configured emergency Owner bootstrap (#1666): the first qualifying sign-in of the reserved subject creates the protected Owner; an assignment, not request authority"},
	{"internal/oidc/first_owner.go", "Service.completeFirstOwner", 2, "first everyday Owner bootstrap (#2533): check for an ordinary Owner and make the one-time assignment; neither is request authority"},
	{"internal/onboarding/service.go", "Service.Dismiss", 1, reasonOnboarding},
	{"internal/onboarding/service.go", "Service.Read", 1, reasonOnboarding},
	{"internal/policy/activation.go", "lockSessionOwnerAuthority", 1, reasonActivation},
	{"internal/policy/fleet_apply.go", "lockFleetApplyAuthority", 1, reasonFleetApply},
	{"internal/scim/service.go", "<package>", 5, reasonSCIM},
	{"internal/scim/service.go", "ProvisionedRole.valid", 3, reasonSCIM},
	{"internal/scim/service.go", "Service.DeactivateUser", 1, reasonSCIM},
	{"internal/scim/service.go", "Service.upsertUser", 1, reasonSCIM},
	{"internal/scim/service.go", "protectedSCIMRole", 1, reasonSCIM},
	{"internal/scim/upgrade_projection.go", "RoleRank", 3, reasonSCIM},
	{"internal/testdb/harness.go", "poolLabel", 1, reasonNotRoleDB},

	// Console, keyed by file.
	{"web/src/auth-client.ts", "<file>", 4, reasonConsoleVocab + ": shared wire values used by the session parser"},
	{"web/src/features/access/AccessPage.tsx", "<file>", 4, reasonConsoleVocab},
	{"web/src/features/access/AssignUserPanel.tsx", "<file>", 4, reasonConsoleVocab + ": the preassignment role picker and its default"},
	{"web/src/features/access/access-api.ts", "<file>", 7, reasonConsoleParser + " (4); " + reasonConsoleS7 + " (1); " + reasonPreassignCeiling + ", restated in the console type and answer parser (2)"},
	{"web/src/features/fleet/FleetPage.tsx", "<file>", 1, reasonConsoleVocab + " (a label)"},
	{"web/src/features/fleet/device-actions-menu.tsx", "<file>", 1, reasonConsoleS7},
	{"web/src/features/fleet/device-groups-panel.tsx", "<file>", 1, reasonNotRoleLabel},
	{"web/src/features/mdm-declarations/ProductivityBuilder.tsx", "<file>", 1, reasonNotRole},
	{"web/src/features/policy/policy-presentation.ts", "<file>", 1, reasonConsoleS7},
}

const (
	reportRecipientsAuditFragment          = "db/schema/000000001660_report_directory_recipients.sql"
	fileVaultCatalogueAuditFragment        = "db/schema/000000001663_filevault_agent_approval_and_catalogue_rename.sql"
	administrativeAttributionAuditFragment = "db/schema/000000001664_administrative_action_attribution.sql"
	settingsWriterAttributionAuditFragment = "db/schema/000000001665_settings_writer_attribution.sql"
	catalogueRetirementAuditFragment       = "db/schema/000000001666_package_catalogue_retirement.sql"
	groupScopeAuditFragment                = "db/schema/000000001667_group_scope_licences_attributes_and_risk_acceptance.sql"
	deviceErasureAuditFragment             = "db/schema/000000001670_device_erasure_shared_ipad_app_installs_and_attribute_scripts.sql"
	managedScriptAuditFragment             = "db/schema/000000001671_managed_scripts_standing_declarations_profile_revisions_and_device_tags.sql"
	custodyBatchAuditFragment              = "db/schema/000000001674_activation_lock_custody_reusable_tokens_version_locks_service_ca_and_scoped_roles.sql"
	backlogBatchAuditFragment              = "db/schema/000000001675_beta_choices_app_removal_device_attachments_and_account_driven_enrolment.sql"
	enrolmentDeliveryAuditFragment         = "db/schema/000000001676_enrolment_delivery_and_catalogue.sql"
	nativeAssignmentAuditFragment          = "db/schema/000000001681_native_assignment_and_target_eligibility.sql"
	deviceMessageAuditFragment             = "db/schema/000000001685_device_message_send_audit.sql"
	logicalNameAuditFragment               = "db/schema/000000001686_device_logical_names.sql"
	deliveryAuthorityAuditFragment         = "db/schema/000000001692_delivery_authority.sql"
	savedTargetsAuditFragment              = "db/schema/000000001696_saved_targets.sql"
	provenanceAuditFragment                = "db/schema/000000001698_provenance_delivery.sql"
	provenanceAuditMigration               = "db/migrations/276_provenance_delivery.sql"
	curatedPolicyAuditFragment             = "db/schema/000000001701_curated_advancement_policy.sql"
	curatedPolicyAuditMigration            = "db/migrations/279_curated_advancement_policy.sql"
	enrolmentIssuerAuditFragment           = "db/schema/000000001707_enrolment_issuers.sql"
	enrolmentIssuerAuditMigration          = "db/migrations/285_enrolment_issuers.sql"
	groupedFoundationAuditFragment         = "db/schema/000000001708_grouped_foundation.sql"
	groupedFoundationAuditMigration        = "db/migrations/286_grouped_foundation.sql"
	appSessionAuditFragment                = "db/schema/000000001710_layer_claims_wave_notices_app_sessions_and_combined_reader.sql"
	appSessionAuditMigration               = "db/migrations/288_layer_claims_wave_notices_app_sessions_and_combined_reader.sql"
	patcherInstallAuditFragment            = "db/schema/000000001713_patcher_install_and_withdrawal.sql"
	patcherInstallAuditMigration           = "db/migrations/291_patcher_install_and_withdrawal.sql"
	policySigningKeyAuditFragment          = "db/schema/000000001716_policy_signing_key_change.sql"
	policySigningKeyAuditMigration         = "db/migrations/294_policy_signing_key_change.sql"
	familyChecksAuditFragment              = "db/schema/000000001721_audit_event_family_checks.sql"
	familyChecksAuditMigration             = "db/migrations/299_audit_event_family_checks.sql"
	licensedSelfServiceFragment            = "db/schema/000000001730_licensed_self_service.sql"
	episodeMaterialFragment                = "db/schema/000000001695_episode_material.sql"
)

func TestRoleNameAuthorityIsAllowlisted(t *testing.T) {
	t.Parallel()
	repo := openRepository(t)
	requireUnchangedInvitationAuditPredicates(t, repo)
	for _, path := range []string{episodeMaterialFragment, licensedSelfServiceFragment} {
		fragment, err := fs.ReadFile(repo, path)
		if err != nil {
			t.Fatal(err)
		}
		for _, predicate := range []string{"cfg.origin='operator'", "act.origin='operator'"} {
			if strings.Count(string(fragment), predicate) != 1 {
				t.Fatalf("%s: expected exactly one declaration origin predicate %q", path, predicate)
			}
		}
	}
	findings := scanRoleNameAuthority(t, repo)
	if problems := compareRoleNameFindings(findings, roleNameAllowlist); len(problems) > 0 {
		t.Fatalf("role-name authority outside the BMC-0106 allowlist (design section 2.3; use a capability instead):\n%s", strings.Join(problems, "\n"))
	}
}

// The count still applies to the entire fragment. Require all eight spellings
// to remain in these exact inherited audit data predicates, not just anywhere
// in the new file.
func requireUnchangedInvitationAuditPredicates(t *testing.T, repo fs.FS) {
	t.Helper()
	const start = `((event_type = 'invitation.created'::text) AND (jsonb_typeof(data)`
	const end = ` OR ((event_type = 'operation.schedule.materialized'::text)`
	predicate := func(path string) string {
		t.Helper()
		data, err := fs.ReadFile(repo, path)
		if err != nil {
			t.Fatal(err)
		}
		source := string(data)
		if strings.Count(source, start) != 1 {
			t.Fatalf("%s: expected one invitation audit data predicate block", path)
		}
		_, tail, _ := strings.Cut(source, start)
		block, _, ok := strings.Cut(tail, end)
		if !ok || !strings.Contains(block, `event_type = 'invitation.accepted'::text`) || len(quotedRoleLiteral.FindAllString(block, -1)) != 8 {
			t.Fatalf("%s: expected both invitation audit data predicates with exactly eight role literals", path)
		}
		return start + block
	}
	want := predicate(reportRecipientsAuditFragment)
	for _, path := range []string{fileVaultCatalogueAuditFragment, administrativeAttributionAuditFragment, settingsWriterAttributionAuditFragment, catalogueRetirementAuditFragment, groupScopeAuditFragment, deviceErasureAuditFragment, managedScriptAuditFragment, custodyBatchAuditFragment} {
		if predicate(path) != want {
			t.Fatalf("%s changed the invitation audit data predicates from fragment 1660", path)
		}
	}
	inherited := predicate(enrolmentDeliveryAuditFragment)
	if inherited != want {
		t.Fatal("fragment 1676 changed the invitation audit data predicates from fragment 1660")
	}
	for _, path := range []string{nativeAssignmentAuditFragment, "db/migrations/259_native_assignment_and_target_eligibility.sql", deviceMessageAuditFragment, "db/migrations/263_device_message_send_audit.sql", logicalNameAuditFragment, "db/migrations/264_device_logical_names.sql", deliveryAuthorityAuditFragment, "db/migrations/270_delivery_authority.sql", savedTargetsAuditFragment, "db/migrations/274_saved_targets.sql"} {
		if predicate(path) != inherited {
			t.Fatalf("%s changed the invitation audit data predicates from fragment 1676", path)
		}
	}
	for _, path := range []string{provenanceAuditFragment, provenanceAuditMigration} {
		data, err := fs.ReadFile(repo, path)
		if err != nil {
			t.Fatal(err)
		}
		source := string(data)
		if predicate(path) != inherited || !provenanceAuditDataOnly(source, inherited) {
			t.Fatalf("%s: expected only eight inherited invitation literals and four assigned preset literals in their audit data predicates", path)
		}
		t.Run("reject-displaced-data/"+filepath.Base(path), func(t *testing.T) {
			for _, mutation := range []struct{ from, to, extra string }{
				{`'owner'::text`, `'other'::text`, `SELECT 1 FROM users WHERE role='owner';`},
				{`'owner','admin','operator','auditor'`, `'other','admin','operator','auditor'`, `GRANT "owner" TO example;`},
				{`payload->>'preset' IN`, `NEW.role IN`, ``},
			} {
				changed := strings.Replace(source, mutation.from, mutation.to, 1)
				if changed == source {
					t.Fatalf("missing negative control target %q", mutation.from)
				}
				changed += "\n" + mutation.extra
				if len(sqlRoleLiteralIndexes(changed)) != 12 {
					t.Fatalf("negative control did not displace %q at the same count", mutation.from)
				}
				if provenanceAuditDataOnly(changed, inherited) {
					t.Fatalf("accepted a role decision in place of %q", mutation.from)
				}
			}
		})
	}
	for _, path := range []string{curatedPolicyAuditFragment, curatedPolicyAuditMigration, enrolmentIssuerAuditFragment, enrolmentIssuerAuditMigration, groupedFoundationAuditFragment, groupedFoundationAuditMigration, appSessionAuditFragment, appSessionAuditMigration, patcherInstallAuditFragment, patcherInstallAuditMigration, policySigningKeyAuditFragment, policySigningKeyAuditMigration} {
		data, err := fs.ReadFile(repo, path)
		if err != nil {
			t.Fatal(err)
		}
		source := string(data)
		if !curatedPolicyAuditDataOnly(source, inherited) {
			t.Fatalf("%s: expected only the eight inherited invitation data literals in the audit payload check", path)
		}
		t.Run("reject-displaced-data/"+filepath.Base(path), func(t *testing.T) {
			changed := strings.Replace(source, `'owner'::text`, `'other'::text`, 1) + "\n" + `GRANT "owner" TO example;`
			if len(sqlRoleLiteralIndexes(changed)) != 8 || curatedPolicyAuditDataOnly(changed, inherited) {
				t.Fatal("expected the same count of role literals, but the displaced literal is a role grant")
			}
		})
	}
}

// Migration 299 moved the invitation rules out of the shared check. Both of its
// executable copies name a role only as an invitation's data.
func TestAuditFamilyChecksNameRolesOnlyAsInvitationData(t *testing.T) {
	repo := openRepository(t)
	for _, path := range []string{familyChecksAuditFragment, familyChecksAuditMigration} {
		data, err := fs.ReadFile(repo, path)
		if err != nil {
			t.Fatal(err)
		}
		source := string(data)
		if !familyCheckInvitationDataOnly(source) {
			t.Fatalf("%s: expected only the eight invitation data literals in audit_events_identity_check", path)
		}
		changed := strings.Replace(source, `'owner'`, `'other'`, 1) + "\n" + `GRANT "owner" TO example;`
		if len(sqlRoleLiteralIndexes(changed)) != 8 || familyCheckInvitationDataOnly(changed) {
			t.Fatalf("%s: accepted a role grant in place of an invitation data literal", path)
		}
	}
}

func familyCheckInvitationDataOnly(source string) bool {
	const check = `ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_identity_check CHECK (`
	const roles = `AND data->>'role' IN ('owner', 'admin', 'operator', 'auditor')`
	_, tail, found := strings.Cut(source, check)
	body, _, closed := strings.Cut(tail, "\n) NOT VALID;")
	if !found || !closed || len(sqlRoleLiteralIndexes(source)) != 8 {
		return false
	}
	for _, event := range []string{"invitation.accepted", "invitation.created"} {
		_, rule, found := strings.Cut(body, "WHEN event_type = '"+event+"' THEN\n")
		if rule, _, _ = strings.Cut(rule, "\n            WHEN "); !found || strings.Count(rule, roles) != 1 {
			return false
		}
	}
	return true
}

func curatedPolicyAuditDataOnly(source, inherited string) bool {
	const check = `ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check CHECK (`
	_, tail, found := strings.Cut(source, check)
	body, _, closed := strings.Cut(tail, "\n) NOT VALID;")
	return found && closed && strings.Count(body, inherited) == 1 && len(sqlRoleLiteralIndexes(source)) == 8
}

// The migration is not part of the general schema scan. Apply the same
// exact count and enclosing audit predicates to both executable copies.
func provenanceAuditDataOnly(source, inherited string) bool {
	const check = `ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check CHECK (`
	const guard = `CREATE FUNCTION public.guard_role_evidence() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    payload jsonb := NEW.data;`
	const presets = `    IF NEW.event_type='user.role-assigned' THEN
        IF (payload - ARRAY['source','connectionId','identityId','pendingUserId','preset','customRoleId','agentUseId']='{}'::jsonb
            AND payload ? 'connectionId' AND (payload ? 'identityId')<>(payload ? 'pendingUserId')
            AND (payload ? 'preset')<>(payload ? 'customRoleId')
            AND (NOT payload ? 'preset' OR payload->>'preset' IN ('owner','admin','operator','auditor'))
            AND ((payload->>'source'='directory' AND NEW.actor_user_id IS NULL AND NOT payload ? 'agentUseId')`
	_, afterCheck, foundCheck := strings.Cut(source, check)
	constraint, _, closedCheck := strings.Cut(afterCheck, "\n) NOT VALID;")
	_, afterGuard, foundGuard := strings.Cut(source, guard)
	body, _, closedGuard := strings.Cut(afterGuard, "\n$$;")
	return foundCheck && closedCheck && strings.Count(constraint, inherited) == 1 &&
		foundGuard && closedGuard && strings.Count(body, presets) == 1 &&
		len(sqlRoleLiteralIndexes(source)) == 12
}

func TestCapabilitiesBuiltFromStringsAreClosed(t *testing.T) {
	t.Parallel()
	if problems := scanCapabilityStrings(t, openRepository(t)); len(problems) > 0 {
		t.Fatalf("capability built from a string outside the closed authz list:\n%s", strings.Join(problems, "\n"))
	}
}

// roleNameFinding is one observed role-name decision.
type roleNameFinding struct {
	file, scope, line, text string
}

func (f roleNameFinding) key() string { return f.file + "|" + f.scope }

func compareRoleNameFindings(findings []roleNameFinding, allowlist []roleNameSite) []string {
	byKey := map[string][]roleNameFinding{}
	for _, finding := range findings {
		byKey[finding.key()] = append(byKey[finding.key()], finding)
	}
	allowed := map[string]roleNameSite{}
	var problems []string
	for _, site := range allowlist {
		key := site.file + "|" + site.scope
		if _, duplicate := allowed[key]; duplicate {
			problems = append(problems, "duplicate allowlist entry "+key)
		}
		allowed[key] = site
		if site.count < 1 || site.reason == "" {
			problems = append(problems, "allowlist entry "+key+" needs a positive count and a reason")
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		got := byKey[key]
		site, ok := allowed[key]
		if ok && site.count == len(got) {
			continue
		}
		want := 0
		if ok {
			want = site.count
		}
		problems = append(problems, fmt.Sprintf("%s: %d role-name decision(s), allowlist says %d", key, len(got), want))
		for _, finding := range got {
			problems = append(problems, fmt.Sprintf("    %s:%s %s", finding.file, finding.line, finding.text))
		}
	}
	for _, site := range allowlist {
		if _, seen := byKey[site.file+"|"+site.scope]; !seen {
			problems = append(problems, "stale allowlist entry "+site.file+"|"+site.scope+": nothing there decides on a role name; remove it")
		}
	}
	return problems
}

const authzImportPath = "github.com/m7kni/brewmdm-control-plane/internal/authz"

var (
	roleConstNames = map[string]bool{"Owner": true, "Admin": true, "Operator": true, "Auditor": true}
	// quotedRoleLiteral matches a role name in single, double or back quotes,
	// in any letter case, inside SQL and console source.
	quotedRoleLiteral = regexp.MustCompile(`(?i)['"` + "`" + `](owner|admin|operator|auditor)['"` + "`" + `]`)
	sqlQueryName      = regexp.MustCompile(`(?m)^--\s*name:\s*(\S+)`)
	capabilityShape   = regexp.MustCompile(`^[a-z][a-z0-9-]*([._:][a-z0-9-]+)+$`)
)

// isRoleName reports whether a string value spells a built-in role in any
// letter case ("owner", "OWNER", "Owner").
func isRoleName(value string) bool {
	switch strings.ToLower(value) {
	case "owner", "admin", "operator", "auditor":
		return true
	}
	return false
}

// openRepository returns the repository root as a root-scoped file system,
// so the scan cannot follow a link out of the tree.
func openRepository(t *testing.T) fs.FS {
	t.Helper()
	root, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root.FS()
}

// scanRoleNameAuthority reports every place the role vocabulary is spelt.
// The rule is deliberately broad, not "comparisons only": a role name used in
// a comparison, a switch case, slices.Contains, strings.EqualFold, a map key,
// a local constant or an assignment is a role-name decision or creates one,
// and a syntactic scan cannot tell those apart reliably. So every spelling
// of the vocabulary must sit in an allowlisted function. An alias (a local
// constant, a renamed import) is caught where it is defined or resolved.
func scanRoleNameAuthority(t *testing.T, repo fs.FS) []roleNameFinding {
	t.Helper()
	var findings []roleNameFinding
	files := goSourceFiles(t, repo)
	aliases := packageRoleConstants(t, repo, files)
	for _, file := range files {
		findings = append(findings, scanGoRoleNames(t, repo, file, aliases)...)
	}
	findings = append(findings, scanSQLRoleNames(t, repo, "db/queries")...)
	findings = append(findings, scanSQLRoleNames(t, repo, "db/schema")...)
	findings = append(findings, scanConsoleRoleNames(t, repo)...)
	return findings
}

// goSourceFiles lists non-test Go under cmd/ and internal/.
func goSourceFiles(t *testing.T, repo fs.FS) []string {
	t.Helper()
	var files []string
	for _, top := range []string{"cmd", "internal"} {
		err := fs.WalkDir(repo, top, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if name := entry.Name(); name == "testdata" || strings.HasPrefix(name, ".") {
					return fs.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			files = append(files, path)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(files)
	return files
}

func parseGo(t *testing.T, repo fs.FS, path string) (*token.FileSet, *ast.File, bool) {
	t.Helper()
	source, err := fs.ReadFile(repo, path)
	if err != nil {
		t.Fatal(err)
	}
	fset, file, err := repotest.ParseFile(path, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	// Only actual sqlc output shapes get the generated exemption. A generated
	// header elsewhere (even in a *db directory) must not hide handwritten code.
	parts := strings.Split(path, "/")
	sqlcOutput := len(parts) == 4 && parts[0] == "internal" && parts[1] == "store" && strings.HasSuffix(parts[2], "db") &&
		(parts[3] == "db.go" || parts[3] == "models.go" || parts[3] == "querier.go" || strings.HasSuffix(parts[3], ".sql.go"))
	return fset, file, sqlcOutput && ast.IsGenerated(file) && strings.Contains(string(source), "// Code generated by sqlc. DO NOT EDIT.")
}

func unquote(literal string) string {
	value, err := strconv.Unquote(literal)
	if err != nil {
		return literal
	}
	return value
}

// authzNames returns the local names under which a file imports authz,
// whatever the alias; inside package authz itself it is empty.
func authzNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, spec := range file.Imports {
		if unquote(spec.Path.Value) != authzImportPath {
			continue
		}
		name := "authz"
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = true
	}
	return names
}

// declaredNames collects identifiers that declare something (constants,
// variables, functions, fields, parameters) so a bare Owner that names a
// declaration is not read as a use of the role constant.
func declaredNames(file *ast.File) map[*ast.Ident]bool {
	declared := map[*ast.Ident]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.ValueSpec:
			for _, name := range value.Names {
				declared[name] = true
			}
		case *ast.FuncDecl:
			declared[value.Name] = true
		case *ast.Field:
			for _, name := range value.Names {
				declared[name] = true
			}
		case *ast.TypeSpec:
			declared[value.Name] = true
		case *ast.SelectorExpr:
			declared[value.Sel] = true // x.Owner is a field or another package's name
		case *ast.KeyValueExpr:
			if key, ok := value.Key.(*ast.Ident); ok {
				declared[key] = true // struct literal field name, unless authz map key (handled below)
			}
		}
		return true
	})
	return declared
}

// roleConstants maps a package import path to its package-level constants
// whose value is a role name, so a use such as RoleAdmin or scim.RoleAdmin
// is a finding where it is used, not only where it is defined.
type roleConstants map[string]map[string]bool

func modulePath(t *testing.T, repo fs.FS) string {
	t.Helper()
	content, err := fs.ReadFile(repo, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(content), "\n") {
		if module, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(module)
		}
	}
	t.Fatal("go.mod has no module line")
	return ""
}

func packageRoleConstants(t *testing.T, repo fs.FS, files []string) roleConstants {
	t.Helper()
	module := modulePath(t, repo)
	constants := roleConstants{}
	type pending struct {
		pkg, name string
		value     ast.Expr
		aliases   map[string]bool
	}
	var specs []pending
	for _, rel := range files {
		_, file, generated := parseGo(t, repo, rel)
		if generated {
			continue
		}
		pkg := module + "/" + filepath.ToSlash(filepath.Dir(rel))
		aliases := authzNames(file)
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for index, name := range value.Names {
					if index < len(value.Values) {
						specs = append(specs, pending{pkg: pkg, name: name.Name, value: value.Values[index], aliases: aliases})
					}
				}
			}
		}
	}
	// Iterate so a constant defined from another role constant resolves too.
	for changed := true; changed; {
		changed = false
		for _, spec := range specs {
			if constants[spec.pkg][spec.name] {
				continue
			}
			if isRoleExpr(unwrapRoleConversion(spec.value), spec.pkg == module+"/internal/authz", spec.aliases, constants[spec.pkg]) {
				if constants[spec.pkg] == nil {
					constants[spec.pkg] = map[string]bool{}
				}
				constants[spec.pkg][spec.name] = true
				changed = true
			}
		}
	}
	return constants
}

// unwrapRoleConversion strips a single-argument conversion such as
// ProvisionedRole("admin") or string(authz.Owner).
func unwrapRoleConversion(expr ast.Expr) ast.Expr {
	expr = ast.Unparen(expr)
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		return ast.Unparen(call.Args[0])
	}
	return expr
}

func isRoleExpr(expr ast.Expr, inAuthz bool, aliases, local map[string]bool) bool {
	switch value := expr.(type) {
	case *ast.BasicLit:
		return value.Kind == token.STRING && isRoleName(unquote(value.Value))
	case *ast.SelectorExpr:
		pkg, ok := value.X.(*ast.Ident)
		return ok && aliases[pkg.Name] && roleConstNames[value.Sel.Name]
	case *ast.Ident:
		return (inAuthz && roleConstNames[value.Name]) || local[value.Name]
	}
	return false
}

// importedPackages maps each local import name in a file to its path.
func importedPackages(file *ast.File) map[string]string {
	imports := map[string]string{}
	for _, spec := range file.Imports {
		path := unquote(spec.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imports[name] = path
	}
	return imports
}

func scanGoRoleNames(t *testing.T, repo fs.FS, rel string, constants roleConstants) []roleNameFinding {
	t.Helper()
	fset, file, generated := parseGo(t, repo, rel)
	if generated {
		// Generated sqlc code repeats db/queries, which is scanned directly.
		return nil
	}
	inAuthz := file.Name.Name == "authz"
	aliases := authzNames(file)
	imports := importedPackages(file)
	declared := declaredNames(file)
	module := modulePath(t, repo)
	local := constants[module+"/"+filepath.ToSlash(filepath.Dir(rel))]
	var findings []roleNameFinding
	record := func(scope string, node ast.Node, text string) {
		findings = append(findings, roleNameFinding{file: rel, scope: scope, line: strconv.Itoa(fset.Position(node.Pos()).Line), text: text})
	}
	visit := func(scope string, root ast.Node) {
		ast.Inspect(root, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.SelectorExpr:
				pkg, ok := value.X.(*ast.Ident)
				if !ok {
					return true
				}
				if aliases[pkg.Name] && roleConstNames[value.Sel.Name] {
					record(scope, value, pkg.Name+"."+value.Sel.Name)
				} else if path, imported := imports[pkg.Name]; imported && path != authzImportPath && constants[path][value.Sel.Name] {
					record(scope, value, pkg.Name+"."+value.Sel.Name+" (role constant)")
				}
			case *ast.Ident:
				if declared[value] {
					return true
				}
				if inAuthz && roleConstNames[value.Name] {
					record(scope, value, value.Name)
				} else if !inAuthz && local[value.Name] {
					record(scope, value, value.Name+" (role constant)")
				}
			case *ast.CompositeLit:
				// A bare role-constant key: Owner inside package authz
				// (capabilitiesByRole), or a package role constant used as a
				// map key elsewhere. A struct literal's field names are not
				// keys, so only map literals and named types count; an elided
				// element type is skipped.
				switch value.Type.(type) {
				case *ast.MapType, *ast.Ident, *ast.SelectorExpr:
				default:
					return true
				}
				for _, element := range value.Elts {
					pair, ok := element.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					key, ok := pair.Key.(*ast.Ident)
					if !ok {
						continue
					}
					if inAuthz && roleConstNames[key.Name] {
						record(scope, key, key.Name+" (map key)")
					} else if !inAuthz && local[key.Name] {
						record(scope, key, key.Name+" (role constant map key)")
					}
				}
			case *ast.BasicLit:
				if value.Kind != token.STRING {
					return true
				}
				text := unquote(value.Value)
				if isRoleName(text) {
					record(scope, value, value.Value)
					return true
				}
				for range sqlRoleLiteralIndexes(text) {
					record(scope, value, "role literal inside a Go string (SQL)")
				}
			}
			return true
		})
	}
	for _, decl := range file.Decls {
		switch value := decl.(type) {
		case *ast.FuncDecl:
			visit(funcScope(value), value)
		case *ast.GenDecl:
			if value.Tok == token.IMPORT {
				continue
			}
			visit("<package>", value)
		}
	}
	return findings
}

func funcScope(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	receiver := decl.Recv.List[0].Type
	for {
		switch value := receiver.(type) {
		case *ast.StarExpr:
			receiver = value.X
			continue
		case *ast.IndexExpr:
			receiver = value.X
			continue
		case *ast.IndexListExpr:
			receiver = value.X
			continue
		}
		break
	}
	if ident, ok := receiver.(*ast.Ident); ok {
		return ident.Name + "." + decl.Name.Name
	}
	return decl.Name.Name
}

var sqlArrayLiteral = regexp.MustCompile(`'\{[^'\n]*\}'`)

// sqlRoleLiteralIndexes includes PostgreSQL array elements, including quoted
// elements, without double-counting the latter as ordinary quoted literals.
func sqlRoleLiteralIndexes(text string) [][]int {
	arrays := sqlArrayLiteral.FindAllStringIndex(text, -1)
	// Keep every quoted spelling: a '{...}' literal might be JSON, not an
	// array. The array pass only adds otherwise-unquoted role elements.
	matches := quotedRoleLiteral.FindAllStringIndex(text, -1)
	for _, array := range arrays {
		offset := array[0] + 2 // skip the opening quote and brace
		for _, element := range strings.Split(text[offset:array[1]-2], ",") {
			if isRoleName(strings.TrimSpace(element)) {
				matches = append(matches, []int{offset, offset + len(element)})
			}
			offset += len(element) + 1
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i][0] < matches[j][0] })
	return matches
}

// scanSQLRoleNames reports every quoted role name in the SQL under dir, any
// operator or column: role = 'owner', 'owner' = role, invited_role IN (...),
// role::text <> 'admin', CASE role WHEN 'admin', and CHECK lists. Queries are
// keyed by their sqlc name; schema fragments by file.
func scanSQLRoleNames(t *testing.T, repo fs.FS, dir string) []roleNameFinding {
	t.Helper()
	var findings []roleNameFinding
	err := fs.WalkDir(repo, dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".sql") {
			return err
		}
		content, err := fs.ReadFile(repo, path)
		if err != nil {
			return err
		}
		text := string(content)
		names := sqlQueryName.FindAllStringSubmatchIndex(text, -1)
		for _, match := range sqlRoleLiteralIndexes(text) {
			scope := "<file>"
			for _, name := range names {
				if name[0] < match[0] {
					scope = text[name[2]:name[3]]
				}
			}
			line := strings.Count(text[:match[0]], "\n") + 1
			findings = append(findings, roleNameFinding{file: path, scope: scope, line: strconv.Itoa(line), text: text[match[0]:match[1]]})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// scanConsoleRoleNames reports every quoted role name in console source:
// comparisons with == or ===, case labels, includes() lists, constant
// aliases and type unions alike.
func scanConsoleRoleNames(t *testing.T, repo fs.FS) []roleNameFinding {
	t.Helper()
	var findings []roleNameFinding
	err := fs.WalkDir(repo, "web/src", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "node_modules" || entry.Name() == "__tests__" {
				return fs.SkipDir
			}
			return nil
		}
		name := entry.Name()
		source := strings.HasSuffix(name, ".ts") || strings.HasSuffix(name, ".tsx")
		if !source || strings.Contains(name, ".test.") || strings.Contains(name, ".spec.") || strings.HasSuffix(name, ".d.ts") {
			return nil
		}
		content, err := fs.ReadFile(repo, path)
		if err != nil {
			return err
		}
		for index, text := range strings.Split(string(content), "\n") {
			for range quotedRoleLiteral.FindAllStringIndex(text, -1) {
				findings = append(findings, roleNameFinding{file: path, scope: "<file>", line: strconv.Itoa(index + 1), text: strings.TrimSpace(text)})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// scanCapabilityStrings finds capabilities built from strings, under any
// import alias of authz:
//   - an explicit Capability(<literal>) conversion must name a closed
//     capability, and Capability(<non-literal>) is refused outside authz;
//   - a literal in a Capability-typed declaration or composite literal, or
//     passed to Allows, AllowsSession or a function whose name contains
//     "Capability", must name a closed capability;
//   - any other capability-shaped literal within two edits of a closed
//     capability is a misspelling that an implicit conversion would carry.
//
// Without go/types, an unrelated function name with an implicit Capability
// parameter can hide a wholly invented capability. Unknown capabilities fail
// closed at runtime; this heuristic is a drift guard, not type-based analysis.
func scanCapabilityStrings(t *testing.T, repo fs.FS) []string {
	t.Helper()
	known := closedCapabilityValues(t, repo)
	var problems []string
	nearMissSeen := map[string]bool{}
	for _, rel := range goSourceFiles(t, repo) {
		fset, file, generated := parseGo(t, repo, rel)
		if generated {
			continue
		}
		inAuthz := file.Name.Name == "authz"
		aliases := authzNames(file)
		isCapabilityType := func(expr ast.Expr) bool {
			switch value := ast.Unparen(expr).(type) {
			case *ast.SelectorExpr:
				pkg, ok := value.X.(*ast.Ident)
				return ok && aliases[pkg.Name] && value.Sel.Name == "Capability"
			case *ast.Ident:
				return inAuthz && value.Name == "Capability"
			case *ast.ArrayType:
				return false
			}
			return false
		}
		elementIsCapability := func(expr ast.Expr) bool {
			switch value := expr.(type) {
			case *ast.ArrayType:
				return isCapabilityType(value.Elt)
			case *ast.MapType:
				return isCapabilityType(value.Key) || isCapabilityType(value.Value)
			}
			return isCapabilityType(expr)
		}
		checked := map[*ast.BasicLit]bool{}
		check := func(expr ast.Expr, why string) {
			literal, ok := ast.Unparen(expr).(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return
			}
			checked[literal] = true
			if !ValidCapability(Capability(unquote(literal.Value))) {
				problems = append(problems, fmt.Sprintf("%s:%d %s %s is not in the closed capability list", rel, fset.Position(literal.Pos()).Line, why, literal.Value))
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.CallExpr:
				if isCapabilityType(value.Fun) && len(value.Args) == 1 {
					if literal, ok := ast.Unparen(value.Args[0]).(*ast.BasicLit); ok && literal.Kind == token.STRING {
						check(literal, "Capability(...)")
					} else if !inAuthz {
						problems = append(problems, fmt.Sprintf("%s:%d Capability(...) converts a non-literal; use an authz constant", rel, fset.Position(value.Pos()).Line))
					}
					return true
				}
				if takesCapability(value.Fun) {
					for _, arg := range value.Args {
						if literal, ok := ast.Unparen(arg).(*ast.BasicLit); ok && literal.Kind == token.STRING && capabilityShape.MatchString(unquote(literal.Value)) {
							check(literal, "argument")
						}
					}
				}
			case *ast.ValueSpec:
				if value.Type != nil && elementIsCapability(value.Type) {
					for _, item := range value.Values {
						check(item, "Capability-typed value")
					}
				}
			case *ast.CompositeLit:
				if value.Type != nil && elementIsCapability(value.Type) {
					for _, element := range value.Elts {
						if pair, ok := element.(*ast.KeyValueExpr); ok {
							if mapType, ok := value.Type.(*ast.MapType); ok {
								if isCapabilityType(mapType.Key) {
									check(pair.Key, "Capability map key")
								}
								if isCapabilityType(mapType.Value) {
									check(pair.Value, "Capability map value")
								}
							}
							continue
						}
						check(element, "Capability element")
					}
				}
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING || checked[literal] {
				return true
			}
			value := unquote(literal.Value)
			if !capabilityShape.MatchString(value) || known[value] {
				return true
			}
			if _, ok := capabilityNearMisses[value]; ok {
				nearMissSeen[value] = true
				return true
			}
			for capability := range known {
				if len(capability) >= 8 && editDistance(value, capability) <= 2 {
					problems = append(problems, fmt.Sprintf("%s:%d %s is two edits or fewer from capability %q; misspelt?", rel, fset.Position(literal.Pos()).Line, literal.Value, capability))
					break
				}
			}
			return true
		})
	}
	for value := range capabilityNearMisses {
		if !nearMissSeen[value] {
			problems = append(problems, fmt.Sprintf("stale near-miss exemption %q: no source spells it", value))
		}
	}
	sort.Strings(problems)
	return problems
}

// capabilityNearMisses are strings within two edits of a capability that are
// deliberately something else.
var capabilityNearMisses = map[string]string{
	"operation.created":    "audit event type, not operations.create",
	"policy.activated":     "audit event type, not policy.activate",
	"fleet:read":           "API token scope, not fleet.read",
	"vulnerabilities:read": "API token scope, not vulnerabilities.read",
	"policy:read":          "API token scope, not policy.read",
}

// closedCapabilityValues reads every Capability constant in authz.go, the
// same closed list ValidCapability accepts (asserted here).
func closedCapabilityValues(t *testing.T, repo fs.FS) map[string]bool {
	t.Helper()
	_, file, _ := parseGo(t, repo, "internal/authz/authz.go")
	values := map[string]bool{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			if typeName, ok := value.Type.(*ast.Ident); !ok || typeName.Name != "Capability" {
				continue
			}
			for _, item := range value.Values {
				if literal, ok := item.(*ast.BasicLit); ok {
					capability := unquote(literal.Value)
					if !ValidCapability(Capability(capability)) {
						t.Fatalf("authz constant %q is not accepted by ValidCapability", capability)
					}
					values[capability] = true
				}
			}
		}
	}
	if len(values) == 0 {
		t.Fatal("no Capability constants found in authz.go")
	}
	return values
}

func editDistance(a, b string) int {
	previous := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current := make([]int, len(b)+1)
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
		}
		previous = current
	}
	return previous[len(b)]
}

// takesCapability reports whether a call's function name says it takes a
// capability: authz.Allows, RequireSessionCapability and the other helpers.
func takesCapability(fun ast.Expr) bool {
	var name string
	switch value := fun.(type) {
	case *ast.SelectorExpr:
		name = value.Sel.Name
	case *ast.Ident:
		name = value.Name
	default:
		return false
	}
	return name == "Allows" || name == "AllowsSession" || strings.Contains(name, "Capability")
}
