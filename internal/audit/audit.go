// Package audit freezes the append boundary. Concrete domain entries are
// constructed here so callers cannot supply arbitrary JSON or authority data.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/auditdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/outboxdb"
)

// Transaction is the narrow atomic execution boundary required by audit
// persistence. pgx.Tx implements it; transaction lifecycle remains owned by
// the business operation, so an appender cannot commit independently.
type Transaction interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// Entry is sealed to this package.
type Entry interface{ auditEntry() }

// Appender is the frozen audit-append signature. The caller must supply the
// same transaction as the business effect.
type Appender interface {
	Append(context.Context, Transaction, Entry) error
}

type FoundationEventName string

const (
	FoundationStarted                 FoundationEventName = "foundation.started"
	UserAuthenticated                 FoundationEventName = "user.authenticated"
	OIDCFirstOwnerGranted             FoundationEventName = "oidc.first-owner.granted"
	DevelopmentAuthenticationUsed     FoundationEventName = "development.authentication.used"
	DeviceEnrollmentApproved          FoundationEventName = "device.enrollment.approved"
	DeviceEnrollmentRejected          FoundationEventName = "device.enrollment.rejected"
	DeviceEnrollmentCompleted         FoundationEventName = "device.enrollment.completed"
	DeviceAuthenticationAnomaly       FoundationEventName = "device.authentication.anomaly"
	DeviceStoppedReporting            FoundationEventName = "device.stopped-reporting"
	DeviceKeyRotated                  FoundationEventName = "device.key.rotated"
	DeviceAuthorityRevoked            FoundationEventName = "device.authority.revoked"
	DeviceRetirementCompleted         FoundationEventName = "device.retirement.completed"
	DeviceUpdateRingAssigned          FoundationEventName = "device.update-ring.assigned"
	DiagnosticsLevelsChanged          FoundationEventName = "diagnostics.levels.changed"
	HomebrewInventoryAccepted         FoundationEventName = "homebrew-inventory-observation-accepted"
	HomebrewContainmentRecorded       FoundationEventName = "homebrew.containment-recorded"
	HomebrewContainmentViolation      FoundationEventName = "homebrew.containment-violation"
	HomebrewMirrorAssignmentPublished FoundationEventName = "homebrew.mirror-assignment.published"
	HomebrewMirrorAssignmentWithdrawn FoundationEventName = "homebrew.mirror-assignment.withdrawn"
	PolicyActivated                   FoundationEventName = "policy.activated"
	RetentionPolicyChanged            FoundationEventName = "retention.policy.changed"
	OperationCreated                  FoundationEventName = "operation.created"
	OperationCancelled                FoundationEventName = "operation.cancelled"
	OperationScheduleCreated          FoundationEventName = "operation.schedule.created"
	OperationScheduleCancelled        FoundationEventName = "operation.schedule.cancelled"
	OperationScheduleMaterialized     FoundationEventName = "operation.schedule.materialized"
	OperationScheduleFailed           FoundationEventName = "operation.schedule.failed"
	OperationScheduleExpired          FoundationEventName = "operation.schedule.expired"
	OperationTargetTerminal           FoundationEventName = "operation.target.terminal"
	OperationTargetDeadLettered       FoundationEventName = "operation.target.dead-lettered"
	ExportMaterialized                FoundationEventName = "export.materialized"
	UserRoleChanged                   FoundationEventName = "user.role.changed"
	UserDisabled                      FoundationEventName = "user.disabled"
	UserReinstated                    FoundationEventName = "user.reinstated"
	UserRemoved                       FoundationEventName = "user.removed"
	ExportDownloaded                  FoundationEventName = "export.downloaded"
	SensitiveValueRead                FoundationEventName = "sensitive.value.read"
	OnboardingDismissed               FoundationEventName = "onboarding.dismissed"
	MDMPushTokenDead                  FoundationEventName = "mdm.push.token-dead" //nolint:gosec // Stable event name.
	MDMEnrolmentInactive              FoundationEventName = "mdm.enrolment.inactive"
	MDMPushRoutingFailure             FoundationEventName = "mdm.push.routing-failure"
	MDMPushCertificateExpiring        FoundationEventName = "mdm.push-certificate.expiring"
	MDMPushCertificateRejected        FoundationEventName = "mdm.push-certificate.rejected"
	MDMBootstrapTokenMissing          FoundationEventName = "mdm.bootstrap-token.missing" //nolint:gosec // Stable event name.
	// MDMFileVaultRotationAlarm: a scheduled FileVault recovery key rotation
	// is overdue or a scheduled attempt failed (BMC-0385). Server actor; the
	// subject is the device; no key material.
	MDMFileVaultRotationAlarm         FoundationEventName = "mdm.filevault.rotation-alarm"
	MDMProfileRemovalRequested        FoundationEventName = "mdm.profile-removal.requested"
	MDMDeclarationSaved               FoundationEventName = "mdm.declaration.saved"
	MDMDeclarationAssigned            FoundationEventName = "mdm.declaration.assigned"
	MDMDeclarationUnassigned          FoundationEventName = "mdm.declaration.unassigned"
	MDMDeclarativeEnablementRequested FoundationEventName = "mdm.declarative.enablement-requested"
	MDMDeclarativeSyncRequested       FoundationEventName = "mdm.declarative.sync-requested"
)

const (
	DeviceEnrollmentPreauthorizationMinted        FoundationEventName = "device.enrollment.preauthorization.minted"
	DeviceEnrollmentPreauthorizationListed        FoundationEventName = "device.enrollment.preauthorization.listed"
	DeviceEnrollmentPreauthorizationRevoked       FoundationEventName = "device.enrollment.preauthorization.revoked"
	DeviceEnrollmentPreauthorizationMintRefused   FoundationEventName = "device.enrollment.preauthorization.mint-refused"
	DeviceEnrollmentPreauthorizationListRefused   FoundationEventName = "device.enrollment.preauthorization.list-refused"
	DeviceEnrollmentPreauthorizationRevokeRefused FoundationEventName = "device.enrollment.preauthorization.revoke-refused"
)

// KnownFoundationEventNames returns the sorted database-admitted event
// vocabulary. The caller receives a fresh slice so a picker cannot mutate the
// server contract. The audit timeline, its filter and the window export show
// only these names. TestAuditEventVocabularyMatchesTheDatabase fails when the
// audit_events check admits a name that is not here. A name the database
// reserves before anything records it belongs here too.
func KnownFoundationEventNames() []string {
	return []string{
		string(AccessDeliveryDecision),
		string(AccessPlanConfirmed),
		string(AccessReleaseGains),
		string(CustomRoleCreated),
		string(CustomRoleRetired),
		string(CustomRoleUpdated),
		string(UserDeviceScopeChanged),
		"api-token.preauthorization-grant.changed",
		string(AuditStreamConfigured),
		string(AuditStreamPaused),
		string(AuditStreamRemoved),
		string(AuditStreamResumed),
		string(BrewfileSourceRevised),
		string(UserOriginControlUpdated),
		"credential.disabled",
		"credential.registered",
		string(CustomAttributeDefinitionsPublished),
		string(CustomAttributeValueChanged),
		"development.authentication.used",
		string(DeviceGroupCreated),
		string(DeviceGroupDeleted),
		string(DeviceGroupRuleChanged),
		string(DeviceGroupUpdated),
		string(DeviceMessageSent),
		string(DeviceAttachmentAdded),
		string(DeviceAttachmentRemoved),
		"device.authentication.anomaly",
		"device.authority.revoked",
		string(DeviceDetailsChanged),
		string(DeviceDirectoryAssignmentCleared),
		string(DeviceDirectoryAssignmentSet),
		"device.enrollment.approved",
		"device.enrollment.completed",
		string(DeviceEnrollmentPreauthorizationListRefused),
		string(DeviceEnrollmentPreauthorizationListed),
		string(DeviceEnrollmentPreauthorizationMintRefused),
		string(DeviceEnrollmentPreauthorizationMinted),
		string(DeviceEnrollmentPreauthorizationRevokeRefused),
		string(DeviceEnrollmentPreauthorizationRevoked),
		"device.enrollment.rejected",
		string(DeviceErased),
		"device.key.rotated",
		"device.reader-pair.activated",
		"device.reader-pair.confirmed",
		"device.reader-pair.withdrawn",
		"device.retirement.completed",
		"device.stopped-reporting",
		"device.update-ring.assigned",
		"diagnostics.levels.changed",
		"export.downloaded",
		"export.materialized",
		"fleet-config.assignment.proposal",
		string(GitGroupProposal),
		string(FleetConfigResourceApplied),
		"foundation.started",
		"homebrew-inventory-observation-accepted",
		string(HomebrewContainmentCleared),
		"homebrew.containment-recorded",
		"homebrew.containment-violation",
		"homebrew.mirror-assignment.published",
		string(HomebrewMirrorAssignmentWithdrawn),
		"invitation.acceptance-refused",
		"invitation.accepted",
		"invitation.create-refused",
		"invitation.created",
		"invitation.resent",
		string(ManagedScriptAssignmentChange),
		string(ManagedScriptRevisionCreated),
		string(ManagedScriptRunRequested),
		string(MDMAccountDrivenAuthenticated),
		string(MDMAccountDrivenProfileIssued),
		string(MDMAccountDrivenRefused),
		string(MDMActivationLockBypassBaseline),
		string(MDMActivationLockBypassEscrowed),
		string(MDMActivationLockBypassMissed),
		string(MDMActivationLockBypassRevealed),
		string(MDMActivationLockPolicyRequest),
		string(MDMActivationLockServerCodeAdmitted),
		string(MDMActivationLockServerCodeSettled),
		string(MDMADEProfileChangeRequested),
		string(MDMADEProfileChangeResolved),
		string(MDMADEManualSyncRequested),
		"mdm.ade.onboarding.abandoned",
		"mdm.ade.onboarding.candidate-validated",
		"mdm.ade.onboarding.completed",
		"mdm.ade.onboarding.refused",
		"mdm.ade.onboarding.started",
		string(MDMADEReleaseTimedOut),
		"mdm.ade.sign-in.completed",
		"mdm.ade.sign-in.policy-saved",
		"mdm.ade.sign-in.refused",
		string(MDMAgentRolloutDeliverySettled),
		string(MDMAgentRolloutRetryRequested),
		string(MDMAgentRolloutTokenDelivered),
		"mdm.app-configuration.assigned",
		"mdm.app-configuration.delivery",
		"mdm.app-configuration.saved",
		"mdm.app-configuration.withdrawn",
		string(MDMAppSessionCreated),
		string(MDMAppSessionEnded),
		string(MDMAppSessionRefused),
		string(MDMAppleBusinessActivityRequested),
		string(MDMAppleBusinessActivityResolved),
		string(MDMApplicationDeliveryRequested),
		"mdm.apps-books.assignment-set",
		"mdm.apps-books.assignment-withdrawn",
		"mdm.apps-books.device-licences-set",
		string(MDMAppsBooksRemovalQueued),
		string(MDMBaselineBindingRead),
		string(MDMBaselineBindingSaved),
		string(MDMBaselineDiffServed),
		string(MDMBaselineExportServed),
		string(MDMBetaChoiceSet),
		string(MDMBootstrapTokenMissing),
		string(MDMCommandCancelled),
		string(MDMEffectiveValuesRead),
		string(MDMConfigurationWithdrawn),
		string(MDMCorrelationResolved),
		string(MDMDeclarationArchived),
		"mdm.declaration.assigned",
		string(MDMDeclarationRenamed),
		string(MDMDeclarationRevisionValuesRead),
		"mdm.declaration.saved",
		"mdm.declaration.unassigned",
		"mdm.declarative.enablement-requested",
		"mdm.declarative.sync-requested",
		string(MDMDestructiveCommandRequested),
		string(MDMDirectoryAssignmentEnded),
		string(MDMDirectoryAssignmentSet),
		string(MDMEnrolmentIssuerActivated),
		string(MDMEnrolmentIssuerDiscarded),
		string(MDMEnrolmentIssuerRetired),
		string(MDMEnrolmentIssuerSaved),
		string(MDMEnrolmentLinkCreated),
		string(MDMEnrolmentLinkRevoked),
		string(MDMEnrolmentLinkUsed),
		string(MDMEnrolmentProfileIssued),
		"mdm.enrolment.acme-identity-issued",
		string(MDMEnrolmentChannelReleased),
		"mdm.enrolment.external-identity-issued",
		string(MDMEnrolmentFirstHoldEnded),
		"mdm.enrolment.identity-replacement-requested",
		"mdm.enrolment.inactive",
		string(MDMEnrolmentRebindApproved),
		string(MDMEnrolmentRebindConsumed),
		string(MDMEnrolmentRebindRefused),
		string(MDMEnrolmentRetired),
		"mdm.filevault.anomaly-resolved",
		"mdm.filevault.escrow-anomaly",
		"mdm.filevault.escrow-key-created",
		"mdm.filevault.escrow-key-rotated",
		"mdm.filevault.prk-escrow-rejected",
		"mdm.filevault.prk-escrowed",
		"mdm.filevault.prk-revealed",
		"mdm.filevault.prk-shredded",
		"mdm.filevault.reveal-burst",
		string(MDMFileVaultRotationAlarm),
		"mdm.filevault.rotation-completed",
		"mdm.filevault.rotation-failed",
		"mdm.filevault.rotation-requested",
		"mdm.filevault.rotation-schedule-set",
		"mdm.filevault.rotation-scheduled",
		string(MDMInactiveRetirementExclusionsChanged),
		string(MDMInactiveRetirementThresholdChanged),
		string(MDMLayerComposerPaused),
		string(MDMLayerComposerResumed),
		string(MDMLayerTargetingCarried),
		string(MDMLayerUnitRejected),
		mdmLicensedSelfServiceRequestedEvent,
		string(MDMLocalAdminCredentialRequested),
		string(MDMLocalAdminCredentialResolved),
		string(MDMLocalAdminPasswordRevealed),
		string(MDMLocalAdminPolicySaved),
		string(MDMLocationRead),
		string(MDMLostModeRequested),
		string(MDMMigrationWaveClosed),
		string(MDMMigrationWaveCreated),
		string(MDMMigrationWaveDevicesAdded),
		string(MDMMigrationWaveDevicesRemoved),
		string(MDMMigrationWaveUpdated),
		string(MDMOperatorDetailsChanged),
		string(MDMPackageCatalogueAssignmentSet),
		string(MDMPackageCatalogueAssignmentWithdrawn),
		string(MDMPackageCatalogueCuratedPolicyApplied),
		string(MDMPackageCatalogueCuratedPolicyChanged),
		string(MDMPackageCatalogueDeliveryRetried),
		string(MDMPackageCatalogueDeliveryRouteChanged),
		string(MDMPackageCatalogueItemCreated),
		string(MDMPackageCatalogueItemRenamed),
		string(MDMPackageCatalogueItemRetired),
		string(MDMPackageCataloguePatcherLabelChanged),
		string(MDMPackageCatalogueReleaseChecked),
		string(MDMPackageCatalogueReleaseSourceChanged),
		string(MDMPackageCatalogueRevisionAdmitted),
		string(MDMPackageCatalogueRevisionApproved),
		string(MDMPackageCatalogueRevisionPromoted),
		string(MDMPackageCatalogueRevisionRefused),
		string(MDMPackageCatalogueRevisionRetired),
		string(MDMPackageCatalogueScheduledStage),
		string(MDMPackageCatalogueScriptsChanged),
		"mdm.profile-removal.requested",
		string(MDMProfileArchived),
		string(MDMProfileAssignmentChanged),
		string(MDMProfileDeclarativeRemoval),
		string(MDMProfileDeliveryRetryRequested),
		string(MDMProfileDownloaded),
		string(MDMProfileFileVaultSaved),
		string(MDMProfileGenerationRetired),
		string(MDMProfileIntentSaved),
		string(MDMProfileLayerComposed),
		string(MDMProfilePPPCSaved),
		string(MDMProfileRevisionValuesRead),
		string(MDMProfileRouteReselected),
		string(MDMProfileRouteSelected),
		"mdm.push-certificate.expiring",
		"mdm.push-certificate.rejected",
		"mdm.push.routing-failure",
		"mdm.push.token-dead",
		string(MDMRecoveryLockChangeRequested),
		string(MDMRecoveryLockChangeResolved),
		string(MDMRecoveryLockPasswordRevealed),
		string(MDMRemoteOperationRequested),
		"mdm.return-to-service.answered",
		"mdm.return-to-service.voided",
		string(MDMSelfServiceApproved),
		mdmSelfServiceFailureEvent,
		string(MDMSelfServiceOfferSet),
		string(MDMSelfServiceOfferWithdrawn),
		string(MDMSelfServiceRejected),
		string(MDMSelfServiceRequested),
		string(MDMServiceCACertificateIssued),
		string(MDMServiceCACertificateRevoked),
		string(MDMServiceCAIssuingActivated),
		string(MDMServiceCAIssuingRequested),
		"mdm.service-ca.issuing-retired",
		string(MDMServiceCertificateConfigurationSaved),
		string(MDMServiceCertificateDeliveryRequested),
		string(MDMServiceCertificateRevocationRecorded),
		string(MDMSettingsCommandRequested),
		"mdm.third-party-patcher.rollout-assignment-set",
		"mdm.third-party-patcher.rollout-assignment-withdrawn",
		string(MDMUpdateLatestHoldAcknowledged),
		string(MDMUpdateLatestIntentSet),
		string(MDMUpdateLatestMajorWithdrawn),
		string(MDMUpdateLatestResolutionCommitted),
		"oidc.admission.changed",
		string(OIDCBindingReplaced),
		string(OIDCEmergencyBootstrapped),
		string(OIDCEmergencyAcknowledged),
		string(OIDCEmergencyDenied),
		string(OIDCEmergencyElevated),
		string(OIDCEmergencySignedIn),
		string(OIDCFirstOwnerGranted),
		string(OIDCRoleFirstUsed),
		"onboarding.dismissed",
		"operation.campaign.remaining-stopped",
		"operation.cancelled",
		"operation.created",
		"operation.schedule.cancelled",
		"operation.schedule.created",
		"operation.schedule.expired",
		"operation.schedule.failed",
		"operation.schedule.materialized",
		"operation.target.dead-lettered",
		"operation.target.terminal",
		string(PackageLocalCommandReported),
		string(PackageTaxonomyOverrideChanged),
		"policy.activated",
		string(PolicySigningKeyChanged),
		string(PolicySigningKeyRetired),
		string(PostureDeviceNonCompliant),
		string(PostureDeviceRecovered),
		string(PostureExceptionExpired),
		string(PostureExceptionGranted),
		string(PostureExceptionRevoked),
		string(PostureIOSUpdateDelaySet),
		string(PostureMacOSUpdateDelaySet),
		string(PostureRuleSwitchedOff),
		string(PostureRuleSwitchedOn),
		"recovery.address.changed",
		"recovery.address.registered",
		"recovery.request.unknown",
		"recovery.session.created",
		"recovery.token.consumed",
		"recovery.token.failed",
		"recovery.token.issued",
		string(ReportScheduleChanged),
		"retention.maintenance.completed",
		"retention.policy.changed",
		string(SCIMCredentialRotated),
		string(SCIMGroupMappingSet),
		string(SCIMUserDeactivated),
		"scim.user.provisioned",
		string(SCIMUserReactivated),
		string(SCIMUserRoleChanged),
		string(SensitiveRevealBurst),
		"sensitive.value.read",
		string(SessionElevationEnded),
		string(OutboundMailTestRecorded),
		string(RuntimeSettingChanged),
		"ubuntu.security-update.cancelled",
		"ubuntu.security-update.closed",
		"ubuntu.security-update.completed",
		"ubuntu.security-update.delivered",
		"ubuntu.security-update.expired",
		"ubuntu.security-update.requested",
		string(UserEnrolmentProfileIssued),
		string(UserEnrolmentRefused),
		string(UserEnrolmentSignedIn),
		"user.authenticated",
		"user.bootstrapped",
		string(UserContactChanged),
		"user.disabled",
		string(UserDisplayNameChanged),
		"user.preassigned",
		"user.reinstated",
		"user.removed",
		string(UserRoleAssigned),
		"user.role.changed",
		string(VersionLockGroupLockSet),
		string(VersionLockGroupLockWithdrawn),
		string(AdvisoryRiskAccepted),
	}
}

type foundationEntry struct{ name FoundationEventName }

// ServerActor is a sealed marker for effects performed by the control plane
// itself. Packages outside audit cannot implement it.
type ServerActor interface{ serverActor() }

type serverActor struct{}

func (serverActor) serverActor() {}

type authEntry struct {
	name    FoundationEventName
	actor   uuid.UUID
	subject uuid.UUID
}

type deviceRetirementEntry struct {
	actor        uuid.UUID
	retiredCount uint64
}

type deviceStoppedReportingEntry struct {
	deviceID   uuid.UUID
	occurredAt time.Time
}

func (deviceRetirementEntry) auditEntry()       {}
func (deviceStoppedReportingEntry) auditEntry() {}

type DevelopmentAuthenticationOutcome string

const (
	DevelopmentAuthenticationAccepted DevelopmentAuthenticationOutcome = "accepted"
	DevelopmentAuthenticationRefused  DevelopmentAuthenticationOutcome = "refused"
)

type developmentAuthenticationEntry struct {
	ownerID uuid.UUID
	outcome DevelopmentAuthenticationOutcome
}

// DeviceAuthenticationAnomalyClass is the complete investigation vocabulary
// for refused or failed device ceremonies. Each class derives its own
// expected and observed facts; callers cannot provide diagnostic prose.
type DeviceAuthenticationAnomalyClass string

const (
	DeviceAuthenticationSessionChallengeUnbound                 DeviceAuthenticationAnomalyClass = "session-challenge-unbound"
	DeviceAuthenticationSessionChallengeTerminal                DeviceAuthenticationAnomalyClass = "session-challenge-terminal"
	DeviceAuthenticationSessionChallengeExpired                 DeviceAuthenticationAnomalyClass = "session-challenge-expired"
	DeviceAuthenticationSessionChallengeStateInvalid            DeviceAuthenticationAnomalyClass = "session-challenge-state-invalid"
	DeviceAuthenticationSessionProofVerificationFailed          DeviceAuthenticationAnomalyClass = "session-proof-verification-failed"
	DeviceAuthenticationRotationCurrentProofVerificationFailed  DeviceAuthenticationAnomalyClass = "rotation-current-proof-verification-failed"
	DeviceAuthenticationRotationProposedProofVerificationFailed DeviceAuthenticationAnomalyClass = "rotation-proposed-proof-verification-failed"
	DeviceAuthenticationRotationProofsVerificationFailed        DeviceAuthenticationAnomalyClass = "rotation-proofs-verification-failed"
	// DeviceAuthenticationEnrolmentKeyHeld names the endpoint that already holds the key of a refused enrolment.
	DeviceAuthenticationEnrolmentKeyHeld DeviceAuthenticationAnomalyClass = "enrolment-key-held-by-active-endpoint"
)

// DeviceAuthenticationAnomalyDisposition states whether the server refused
// the anomalous request or tolerated it. It deliberately carries no severity
// or inferred attacker intent.
type DeviceAuthenticationAnomalyDisposition string

const (
	DeviceAuthenticationAnomalyRefused   DeviceAuthenticationAnomalyDisposition = "refused"
	DeviceAuthenticationAnomalyTolerated DeviceAuthenticationAnomalyDisposition = "tolerated"
)

type deviceAuthenticationAnomalyEntry struct {
	class       DeviceAuthenticationAnomalyClass
	disposition DeviceAuthenticationAnomalyDisposition
	deviceID    uuid.UUID
	keyID       uuid.UUID
	challengeID uuid.UUID
	operationID uuid.UUID
}

type InventoryProjectionOutcome string

const (
	InventoryProjectionBaseline          InventoryProjectionOutcome = "baseline"
	InventoryProjectionAdvancedChanged   InventoryProjectionOutcome = "advanced-changed"
	InventoryProjectionAdvancedUnchanged InventoryProjectionOutcome = "advanced-unchanged"
	InventoryProjectionOutOfOrder        InventoryProjectionOutcome = "out-of-order"
)

type inventoryEntry struct {
	deviceID          uuid.UUID
	receiptID         uuid.UUID
	collectedAt       time.Time
	acceptedAt        time.Time
	projectionOutcome InventoryProjectionOutcome
}

type ContainmentOutcome string

const (
	ContainmentPolicyUnavailable              ContainmentOutcome = "policy-unavailable-or-corrupt"
	ContainmentTargetDenied                   ContainmentOutcome = "target-denied"
	ContainmentPredictionUnavailable          ContainmentOutcome = "prediction-unavailable-or-ambiguous"
	ContainmentPredictedMemberDenied          ContainmentOutcome = "predicted-member-denied"
	ContainmentPreStateChanged                ContainmentOutcome = "pre-state-changed"
	ContainmentExecutedContained              ContainmentOutcome = "executed-contained"
	ContainmentExecutedWithAdmittedDivergence ContainmentOutcome = "executed-with-admitted-divergence"
	ContainmentExecutionFailedContained       ContainmentOutcome = "execution-failed-contained"
	ContainmentBreach                         ContainmentOutcome = "containment-breach"
	ContainmentUnknown                        ContainmentOutcome = "containment-unknown"
)

type containmentEntry struct {
	deviceID    uuid.UUID
	executionID uuid.UUID
	acceptedAt  time.Time
	outcome     ContainmentOutcome
}

type retentionPolicyChangedEntry struct {
	actorUserID uuid.UUID
	revision    uint64
	occurredAt  time.Time
}

type exportMaterializedEntry struct {
	actorUserID        uuid.UUID
	exportID           uuid.UUID
	occurredAt         time.Time
	complianceRowCount *int64
	downloaded         bool
}

type deviceUpdateRingAssignedEntry struct {
	actorUserID uuid.UUID
	deviceID    uuid.UUID
	ring        string
	occurredAt  time.Time
}

// DiagnosticsLevelScope and DiagnosticsLevelMutation are the complete audit
// vocabulary for the diagnostics configuration targets and their two
// mutations. The configured values and expiry are deliberately absent: the
// durable diagnostics rows are the source of those bounded values, while the
// audit fact records who changed which target and how.
type DiagnosticsLevelScope string

const (
	DiagnosticsLevelScopeFleet  DiagnosticsLevelScope = "fleet"
	DiagnosticsLevelScopeDevice DiagnosticsLevelScope = "device"
	DiagnosticsLevelScopeGroup  DiagnosticsLevelScope = "group"
)

type DiagnosticsLevelMutation string

const (
	DiagnosticsLevelsSet     DiagnosticsLevelMutation = "set"
	DiagnosticsLevelsCleared DiagnosticsLevelMutation = "cleared"
)

type diagnosticsLevelsChangedEntry struct {
	actorUserID uuid.UUID
	deviceID    uuid.UUID
	scope       DiagnosticsLevelScope
	mutation    DiagnosticsLevelMutation
	occurredAt  time.Time
}

type mdmPushEnrolmentEntry struct {
	name                FoundationEventName
	enrolmentID         uuid.UUID
	inactivityStartedAt time.Time
	missingSince        time.Time
	routingTopic        string
	tokenUpdateTally    int
	occurredAt          time.Time
}

type mdmPushCertificateEntry struct {
	name       FoundationEventName
	cause      string
	expiresAt  time.Time
	occurredAt time.Time
}

type mdmProfileRemovalRequestedEntry struct {
	ownerID           uuid.UUID
	enrolmentID       uuid.UUID
	payloadIdentifier string
	commandUUID       uuid.UUID
	occurredAt        time.Time
}

// OperationTargetState is the closed terminal portion of the command-store
// target state machine. Queued and in-progress states are intentionally not
// audit facts: a terminal audit record must never make a mutable state look
// final.
type OperationTargetState string

const (
	OperationTargetCancelled        OperationTargetState = "cancelled"
	OperationTargetExpired          OperationTargetState = "expired"
	OperationTargetSucceeded        OperationTargetState = "succeeded"
	OperationTargetFailed           OperationTargetState = "failed"
	OperationTargetAuthorityRevoked OperationTargetState = "target-authority-revoked"
)

// OperationTerminalDisposition is the exact current command-store terminal
// vocabulary. It is deliberately not an arbitrary diagnostic or error field.
type OperationTerminalDisposition string

const (
	OperationTerminalAttemptsExhausted                        OperationTerminalDisposition = "attempts-exhausted"
	OperationTerminalAuthorityRevoked                         OperationTerminalDisposition = "authority-revoked"
	OperationTerminalAuthorityRevokedPostconditionUnavailable OperationTerminalDisposition = "authority-revoked-postcondition-unavailable"
	OperationTerminalCancelled                                OperationTerminalDisposition = "cancelled"
	OperationTerminalExpired                                  OperationTerminalDisposition = "expired"
	OperationTerminalFailed                                   OperationTerminalDisposition = "failed"
	OperationTerminalLeaseLost                                OperationTerminalDisposition = "lease-lost"
	OperationTerminalPolicyChanged                            OperationTerminalDisposition = "policy-changed"
	OperationTerminalPolicyUnavailable                        OperationTerminalDisposition = "policy-unavailable"
	OperationTerminalSucceeded                                OperationTerminalDisposition = "succeeded"
)

type operationOwnerEntry struct {
	name        FoundationEventName
	ownerID     uuid.UUID
	operationID uuid.UUID
	occurredAt  time.Time
}

type operationDeviceSelfServiceEntry struct {
	deviceID    uuid.UUID
	operationID uuid.UUID
	occurredAt  time.Time
}

type operationScheduleOwnerEntry struct {
	name       FoundationEventName
	actorID    uuid.UUID
	scheduleID uuid.UUID
	occurredAt time.Time
}

type operationScheduleMaterializedEntry struct {
	scheduleID              uuid.UUID
	operationID, campaignID *uuid.UUID
	occurredAt              time.Time
}

type OperationScheduleTerminalState string

const (
	OperationScheduleFailedState  OperationScheduleTerminalState = "failed"
	OperationScheduleExpiredState OperationScheduleTerminalState = "expired"
)

type OperationScheduleTerminalReason string

const (
	OperationScheduleCreatorAuthorityUnavailable OperationScheduleTerminalReason = "creator-authority-unavailable"
	OperationScheduleMaterializationConflict     OperationScheduleTerminalReason = "materialization-conflict"
	OperationScheduleWindowExpired               OperationScheduleTerminalReason = "window-expired"
)

type operationScheduleTerminalEntry struct {
	state      OperationScheduleTerminalState
	reason     OperationScheduleTerminalReason
	scheduleID uuid.UUID
	occurredAt time.Time
}

type operationTargetTerminalEntry struct {
	operationID         uuid.UUID
	endpointID          uuid.UUID
	targetState         OperationTargetState
	terminalDisposition OperationTerminalDisposition
	occurredAt          time.Time
}

type operationTargetDeadLetteredEntry struct {
	operationID         uuid.UUID
	endpointID          uuid.UUID
	deliveryAttemptID   uuid.UUID
	terminalDisposition OperationTerminalDisposition
	occurredAt          time.Time
}

func (foundationEntry) auditEntry()                 {}
func (deviceUpdateRingAssignedEntry) auditEntry()   {}
func (diagnosticsLevelsChangedEntry) auditEntry()   {}
func (mdmPushEnrolmentEntry) auditEntry()           {}
func (mdmPushCertificateEntry) auditEntry()         {}
func (mdmProfileRemovalRequestedEntry) auditEntry() {}

func FoundationEvent(name FoundationEventName) Entry {
	switch name {
	case FoundationStarted:
		return foundationEntry{name: name}
	default:
		panic("invalid foundation audit event")
	}
}

func NewUserAuthenticated(userID string) (Entry, error) {
	return authEvent(UserAuthenticated, userID, userID)
}

// NewOIDCFirstOwnerGranted records only the local user as actor and subject.
func NewOIDCFirstOwnerGranted(userID string) (Entry, error) {
	return authEvent(OIDCFirstOwnerGranted, userID, userID)
}
func NewUserRoleChanged(actorUserID, subjectUserID string) (Entry, error) {
	return authEvent(UserRoleChanged, actorUserID, subjectUserID)
}

func NewUserDisabled(actorUserID, subjectUserID string) (Entry, error) {
	return authEvent(UserDisabled, actorUserID, subjectUserID)
}

func NewUserReinstated(actorUserID, subjectUserID string) (Entry, error) {
	return authEvent(UserReinstated, actorUserID, subjectUserID)
}

func NewUserRemoved(actorUserID, subjectUserID string) (Entry, error) {
	return authEvent(UserRemoved, actorUserID, subjectUserID)
}

func NewExportDownloaded(actorUserID, exportID string) (Entry, error) {
	return authEvent(ExportDownloaded, actorUserID, exportID)
}

func NewOnboardingDismissed(actorUserID string) (Entry, error) {
	return authEvent(OnboardingDismissed, actorUserID, actorUserID)
}

func NewDevelopmentAuthenticationUsed(ownerUserID string, outcome DevelopmentAuthenticationOutcome) (Entry, error) {
	ownerID, err := parseCanonicalAuditUUID(ownerUserID)
	if err != nil {
		return nil, errors.New("development authentication owner identity is invalid")
	}
	switch outcome {
	case DevelopmentAuthenticationAccepted, DevelopmentAuthenticationRefused:
	default:
		return nil, errors.New("development authentication outcome is invalid")
	}
	return developmentAuthenticationEntry{ownerID: ownerID, outcome: outcome}, nil
}
func NewDeviceEnrollmentApproved(ownerUserID, claimID string) (Entry, error) {
	return authEvent(DeviceEnrollmentApproved, ownerUserID, claimID)
}
func NewDeviceEnrollmentRejected(ownerUserID, claimID string) (Entry, error) {
	return authEvent(DeviceEnrollmentRejected, ownerUserID, claimID)
}

// Server returns the only actor accepted for server-completed device
// enrollment. Its concrete type is deliberately private: callers cannot turn
// a user identity into a server actor.
func Server() ServerActor { return serverActor{} }

func NewDeviceEnrollmentCompleted(actor ServerActor, deviceID string) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	return authEvent(DeviceEnrollmentCompleted, "", deviceID)
}

// NewMDMPushTokenDead records the immutable APNs outcome that ended delivery
// for one enrolment. The caller supplies the server marker because APNs, not
// an operator, caused the state transition.
func NewMDMPushTokenDead(actor ServerActor, enrolmentID string, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	enrolment, err := parseCanonicalAuditUUID(enrolmentID)
	if err != nil || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM push token-dead audit entry is invalid")
	}
	return mdmPushEnrolmentEntry{name: MDMPushTokenDead, enrolmentID: enrolment, occurredAt: occurredAt}, nil
}

// NewMDMEnrolmentInactive records the one continuous absence that began with
// a token-dead outcome. A later TokenUpdate makes a new start possible.
func NewMDMEnrolmentInactive(actor ServerActor, enrolmentID string, inactivityStartedAt, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	enrolment, err := parseCanonicalAuditUUID(enrolmentID)
	if err != nil || !validAuditOccurredAt(inactivityStartedAt) || !validAuditOccurredAt(occurredAt) || occurredAt.Before(inactivityStartedAt) {
		return nil, errors.New("MDM enrolment inactive audit entry is invalid")
	}
	return mdmPushEnrolmentEntry{name: MDMEnrolmentInactive, enrolmentID: enrolment, inactivityStartedAt: inactivityStartedAt, occurredAt: occurredAt}, nil
}

// NewMDMBootstrapTokenMissing records one continuous supported-but-unescrowed
// condition. The retained fact is a timestamp, never a bootstrap token.
func NewMDMBootstrapTokenMissing(actor ServerActor, enrolmentID string, missingSince, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	enrolment, err := parseCanonicalAuditUUID(enrolmentID)
	if err != nil || !validAuditOccurredAt(missingSince) || !validAuditOccurredAt(occurredAt) || occurredAt.Before(missingSince) {
		return nil, errors.New("MDM bootstrap-token audit entry is invalid")
	}
	return mdmPushEnrolmentEntry{name: MDMBootstrapTokenMissing, enrolmentID: enrolment, missingSince: missingSince, occurredAt: occurredAt}, nil
}

func NewMDMPushRoutingFailure(actor ServerActor, enrolmentID, topic string, tokenUpdateTally int, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	enrolment, err := parseCanonicalAuditUUID(enrolmentID)
	if err != nil || topic == "" || tokenUpdateTally < 1 || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM push routing-failure audit entry is invalid")
	}
	return mdmPushEnrolmentEntry{name: MDMPushRoutingFailure, enrolmentID: enrolment, routingTopic: topic, tokenUpdateTally: tokenUpdateTally, occurredAt: occurredAt}, nil
}

func NewMDMPushCertificateExpiring(actor ServerActor, expiresAt, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	if !validAuditOccurredAt(expiresAt) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM push certificate expiry audit entry is invalid")
	}
	return mdmPushCertificateEntry{name: MDMPushCertificateExpiring, cause: "renewal-window", expiresAt: expiresAt, occurredAt: occurredAt}, nil
}

func NewMDMPushCertificateRejected(actor ServerActor, expiresAt, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	if !validAuditOccurredAt(expiresAt) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM push certificate rejection audit entry is invalid")
	}
	return mdmPushCertificateEntry{name: MDMPushCertificateRejected, cause: "provider-rejected", expiresAt: expiresAt, occurredAt: occurredAt}, nil
}

// NewMDMProfileRemovalRequested records the exact bounded profile identifier
// and command identity that an authorised actor requested for one enrolment. The command
// enqueue and this append share the caller-owned transaction.
func NewMDMProfileRemovalRequested(actorUserID, enrolmentID, payloadIdentifier, commandUUID string, occurredAt time.Time) (Entry, error) {
	owner, ownerErr := parseCanonicalAuditUUID(actorUserID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	command, commandErr := parseCanonicalAuditUUID(commandUUID)
	if ownerErr != nil || enrolmentErr != nil || commandErr != nil || !validMDMProfileRemovalPayloadIdentifier(payloadIdentifier) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM profile removal audit entry is invalid")
	}
	return mdmProfileRemovalRequestedEntry{
		ownerID: owner, enrolmentID: enrolment, payloadIdentifier: payloadIdentifier, commandUUID: command, occurredAt: occurredAt,
	}, nil
}

func NewDeviceSessionAuthenticationAnomaly(class DeviceAuthenticationAnomalyClass, disposition DeviceAuthenticationAnomalyDisposition, deviceID, keyID, challengeID string) (Entry, error) {
	if !validSessionAuthenticationAnomalyClass(class) || !validDeviceAuthenticationAnomalyDisposition(class, disposition) {
		return nil, errors.New("device session authentication anomaly is invalid")
	}
	device, deviceErr := parseCanonicalAuditUUID(deviceID)
	key, keyErr := parseCanonicalAuditUUID(keyID)
	challenge, challengeErr := parseCanonicalAuditUUID(challengeID)
	if deviceErr != nil || keyErr != nil || challengeErr != nil {
		return nil, errors.New("device session authentication anomaly identity is invalid")
	}
	return deviceAuthenticationAnomalyEntry{
		class: class, disposition: disposition, deviceID: device, keyID: key, challengeID: challenge,
	}, nil
}

func NewDeviceRotationAuthenticationAnomaly(class DeviceAuthenticationAnomalyClass, disposition DeviceAuthenticationAnomalyDisposition, deviceID, keyID, operationID string) (Entry, error) {
	if !validRotationAuthenticationAnomalyClass(class) || !validDeviceAuthenticationAnomalyDisposition(class, disposition) {
		return nil, errors.New("device rotation authentication anomaly is invalid")
	}
	device, deviceErr := parseCanonicalAuditUUID(deviceID)
	key, keyErr := parseCanonicalAuditUUID(keyID)
	operation, operationErr := parseCanonicalAuditUUID(operationID)
	if deviceErr != nil || keyErr != nil || operationErr != nil {
		return nil, errors.New("device rotation authentication anomaly identity is invalid")
	}
	return deviceAuthenticationAnomalyEntry{
		class: class, disposition: disposition, deviceID: device, keyID: key, operationID: operation,
	}, nil
}

// NewDeviceEnrolmentKeyHeldAnomaly records that an enrolment was refused because an active endpoint holds
// its key. The device and key are the holder's: the refused machine has no endpoint. The challenge is the
// one the refused machine answered.
func NewDeviceEnrolmentKeyHeldAnomaly(holderDeviceID, holderKeyID, challengeID string) (Entry, error) {
	device, deviceErr := parseCanonicalAuditUUID(holderDeviceID)
	key, keyErr := parseCanonicalAuditUUID(holderKeyID)
	challenge, challengeErr := parseCanonicalAuditUUID(challengeID)
	if deviceErr != nil || keyErr != nil || challengeErr != nil {
		return nil, errors.New("device enrolment key anomaly identity is invalid")
	}
	return deviceAuthenticationAnomalyEntry{
		class: DeviceAuthenticationEnrolmentKeyHeld, disposition: DeviceAuthenticationAnomalyRefused,
		deviceID: device, keyID: key, challengeID: challenge,
	}, nil
}

func validSessionAuthenticationAnomalyClass(class DeviceAuthenticationAnomalyClass) bool {
	switch class {
	case DeviceAuthenticationSessionChallengeUnbound, DeviceAuthenticationSessionChallengeTerminal,
		DeviceAuthenticationSessionChallengeExpired, DeviceAuthenticationSessionChallengeStateInvalid,
		DeviceAuthenticationSessionProofVerificationFailed:
		return true
	default:
		return false
	}
}

func validRotationAuthenticationAnomalyClass(class DeviceAuthenticationAnomalyClass) bool {
	switch class {
	case DeviceAuthenticationRotationCurrentProofVerificationFailed,
		DeviceAuthenticationRotationProposedProofVerificationFailed,
		DeviceAuthenticationRotationProofsVerificationFailed:
		return true
	default:
		return false
	}
}

func validDeviceAuthenticationAnomalyDisposition(class DeviceAuthenticationAnomalyClass, disposition DeviceAuthenticationAnomalyDisposition) bool {
	if disposition == DeviceAuthenticationAnomalyRefused {
		return true
	}
	return disposition == DeviceAuthenticationAnomalyTolerated && class == DeviceAuthenticationSessionChallengeExpired
}

func deviceAuthenticationAnomalyFacts(class DeviceAuthenticationAnomalyClass) (ceremony, expected, observed string, ok bool) {
	switch class {
	case DeviceAuthenticationSessionChallengeUnbound:
		return "device-session", "challenge-bound-to-device-key", "challenge-not-bound-to-device-key", true
	case DeviceAuthenticationSessionChallengeTerminal:
		return "device-session", "challenge-pending", "challenge-terminal", true
	case DeviceAuthenticationSessionChallengeExpired:
		return "device-session", "challenge-unexpired", "challenge-expired", true
	case DeviceAuthenticationSessionChallengeStateInvalid:
		return "device-session", "challenge-state-valid", "challenge-state-invalid", true
	case DeviceAuthenticationSessionProofVerificationFailed:
		return "device-session", "proof-valid", "proof-invalid", true
	case DeviceAuthenticationRotationCurrentProofVerificationFailed:
		return "device-key-rotation", "current-key-proof-valid", "current-key-proof-invalid", true
	case DeviceAuthenticationRotationProposedProofVerificationFailed:
		return "device-key-rotation", "proposed-key-proof-valid", "proposed-key-proof-invalid", true
	case DeviceAuthenticationRotationProofsVerificationFailed:
		return "device-key-rotation", "current-and-proposed-key-proofs-valid", "current-and-proposed-key-proofs-invalid", true
	case DeviceAuthenticationEnrolmentKeyHeld:
		return "device-enrolment", "key-not-held-by-active-endpoint", "key-held-by-active-endpoint", true
	default:
		return "", "", "", false
	}
}

func NewDeviceStoppedReporting(actor ServerActor, deviceID string, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	device, err := parseCanonicalAuditUUID(deviceID)
	if err != nil || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("device stopped-reporting audit entry is invalid")
	}
	return deviceStoppedReportingEntry{deviceID: device, occurredAt: occurredAt}, nil
}
func NewDeviceKeyRotated(endpointID string) (Entry, error) {
	return authEvent(DeviceKeyRotated, "", endpointID)
}
func NewDeviceAuthorityRevoked(ownerUserID, endpointID string) (Entry, error) {
	return authEvent(DeviceAuthorityRevoked, ownerUserID, endpointID)
}
func NewDeviceRetirementCompleted(ownerUserID string, retiredCount uint64) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(ownerUserID)
	if err != nil || retiredCount == 0 || retiredCount > uint64(^uint64(0)>>1) {
		return nil, errors.New("device retirement audit entry is invalid")
	}
	return deviceRetirementEntry{actor: actor, retiredCount: retiredCount}, nil
}
func NewDeviceUpdateRingAssigned(actorUserID, deviceID, ring string, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	device, deviceErr := parseCanonicalAuditUUID(deviceID)
	if actorErr != nil || deviceErr != nil || !validAuditOccurredAt(occurredAt) ||
		(ring != "canary" && ring != "early" && ring != "broad") {
		return nil, errors.New("device update ring assignment audit entry is invalid")
	}
	return deviceUpdateRingAssignedEntry{actorUserID: actor, deviceID: device, ring: ring, occurredAt: occurredAt}, nil
}

func NewDiagnosticsLevelsChanged(actorUserID, deviceID string, scope DiagnosticsLevelScope, mutation DiagnosticsLevelMutation, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	device := uuid.Nil
	deviceErr := error(nil)
	if deviceID != "" {
		device, deviceErr = parseCanonicalAuditUUID(deviceID)
	}
	validTarget := scope == DiagnosticsLevelScopeFleet && deviceID == "" ||
		(scope == DiagnosticsLevelScopeDevice || scope == DiagnosticsLevelScopeGroup) && deviceID != ""
	if actorErr != nil || deviceErr != nil || !validTarget || !validAuditOccurredAt(occurredAt) ||
		(mutation != DiagnosticsLevelsSet && mutation != DiagnosticsLevelsCleared) {
		return nil, errors.New("diagnostics levels audit entry is invalid")
	}
	return diagnosticsLevelsChangedEntry{actorUserID: actor, deviceID: device, scope: scope, mutation: mutation, occurredAt: occurredAt}, nil
}
func NewPolicyActivated(ownerUserID, policyID string) (Entry, error) {
	return authEvent(PolicyActivated, ownerUserID, policyID)
}

func NewHomebrewMirrorAssignmentPublished(ownerUserID, assignmentID string) (Entry, error) {
	return authEvent(HomebrewMirrorAssignmentPublished, ownerUserID, assignmentID)
}

// NewHomebrewMirrorAssignmentWithdrawn attributes the withdrawal without retaining the endpoint identifier in audit.
func NewHomebrewMirrorAssignmentWithdrawn(ownerUserID, withdrawalID string) (Entry, error) {
	return authEvent(HomebrewMirrorAssignmentWithdrawn, ownerUserID, withdrawalID)
}

// NewRetentionPolicyChanged records only the actor and resulting revision;
// selected windows and scheduler values remain out of audit data.
func NewRetentionPolicyChanged(actorUserID string, revision uint64, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	if actorErr != nil || revision == 0 || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("retention policy changed audit entry is invalid")
	}
	return retentionPolicyChangedEntry{actorUserID: actor, revision: revision, occurredAt: occurredAt}, nil
}

// NewExportMaterialized records the actor and immutable export identity. The
// model, empty filter, and row count live in the export audit detail row keyed
// by this subject so the general audit vocabulary does not duplicate them.
func NewExportMaterialized(actorUserID, exportID string, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	export, exportErr := parseCanonicalAuditUUID(exportID)
	if actorErr != nil || exportErr != nil || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("materialized export audit entry is invalid")
	}
	return exportMaterializedEntry{actorUserID: actor, exportID: export, occurredAt: occurredAt}, nil
}

// NewComplianceExportActivity records a scoped export's row count without
// accepting device rows or any free-form scope data.
func NewComplianceExportActivity(actorUserID, exportID string, kind FoundationEventName, rowCount int64, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	export, exportErr := parseCanonicalAuditUUID(exportID)
	if actorErr != nil || exportErr != nil || rowCount < 0 ||
		(kind != ExportMaterialized && kind != ExportDownloaded) ||
		(kind == ExportMaterialized && !validAuditOccurredAt(occurredAt)) ||
		(kind == ExportDownloaded && !occurredAt.IsZero()) {
		return nil, errors.New("compliance export audit entry is invalid")
	}
	return exportMaterializedEntry{actorUserID: actor, exportID: export, occurredAt: occurredAt, complianceRowCount: &rowCount, downloaded: kind == ExportDownloaded}, nil
}

// NewOperationCreated records only that an Owner created the immutable
// operation identity. It intentionally excludes the command, package,
// target snapshot, policy context, and idempotency material.
func NewOperationCreated(ownerUserID, operationID string, occurredAt time.Time) (Entry, error) {
	return newOperationOwnerEntry(OperationCreated, ownerUserID, operationID, occurredAt)
}

// NewDeviceSelfServiceOperationCreated records the authenticated endpoint as
// the creator. Local macOS requester coordinates remain on the operation row;
// they are not promoted to control-plane user authority.
func NewDeviceSelfServiceOperationCreated(
	deviceID, operationID string,
	occurredAt time.Time,
) (Entry, error) {
	device, deviceErr := parseCanonicalAuditUUID(deviceID)
	operation, operationErr := parseCanonicalAuditUUID(operationID)
	if deviceErr != nil || operationErr != nil || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("device self-service operation audit entry is invalid")
	}
	return operationDeviceSelfServiceEntry{
		deviceID: device, operationID: operation, occurredAt: occurredAt,
	}, nil
}

// NewOperationCancelled records only that an Owner cancelled the immutable
// operation identity. It carries no delivery or target data.
func NewOperationCancelled(ownerUserID, operationID string, occurredAt time.Time) (Entry, error) {
	return newOperationOwnerEntry(OperationCancelled, ownerUserID, operationID, occurredAt)
}

func NewOperationScheduleCreated(actorUserID, scheduleID string, occurredAt time.Time) (Entry, error) {
	return newOperationScheduleOwnerEntry(OperationScheduleCreated, actorUserID, scheduleID, occurredAt)
}

func NewOperationScheduleCancelled(actorUserID, scheduleID string, occurredAt time.Time) (Entry, error) {
	return newOperationScheduleOwnerEntry(OperationScheduleCancelled, actorUserID, scheduleID, occurredAt)
}

func newOperationScheduleOwnerEntry(name FoundationEventName, actorUserID, scheduleID string, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	schedule, scheduleErr := parseCanonicalAuditUUID(scheduleID)
	if actorErr != nil || scheduleErr != nil || !validAuditOccurredAt(occurredAt) || (name != OperationScheduleCreated && name != OperationScheduleCancelled) {
		return nil, errors.New("operation schedule owner audit entry is invalid")
	}
	return operationScheduleOwnerEntry{name: name, actorID: actor, scheduleID: schedule, occurredAt: occurredAt}, nil
}

// NewOperationScheduleMaterialized names the one operation or the one campaign
// that the schedule started.
func NewOperationScheduleMaterialized(actor ServerActor, scheduleID string, operationID, campaignID *uuid.UUID, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	schedule, scheduleErr := parseCanonicalAuditUUID(scheduleID)
	if scheduleErr != nil || (operationID == nil) == (campaignID == nil) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("operation schedule materialized audit entry is invalid")
	}
	return operationScheduleMaterializedEntry{scheduleID: schedule, operationID: operationID, campaignID: campaignID, occurredAt: occurredAt}, nil
}

func NewOperationScheduleTerminated(actor ServerActor, scheduleID string, state OperationScheduleTerminalState, reason OperationScheduleTerminalReason, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	schedule, scheduleErr := parseCanonicalAuditUUID(scheduleID)
	validPair := state == OperationScheduleFailedState && (reason == OperationScheduleCreatorAuthorityUnavailable || reason == OperationScheduleMaterializationConflict) || state == OperationScheduleExpiredState && reason == OperationScheduleWindowExpired
	if scheduleErr != nil || !validPair || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("operation schedule terminal audit entry is invalid")
	}
	return operationScheduleTerminalEntry{state: state, reason: reason, scheduleID: schedule, occurredAt: occurredAt}, nil
}

func newOperationOwnerEntry(name FoundationEventName, ownerUserID, operationID string, occurredAt time.Time) (Entry, error) {
	owner, ownerErr := parseCanonicalAuditUUID(ownerUserID)
	operation, operationErr := parseCanonicalAuditUUID(operationID)
	if ownerErr != nil || operationErr != nil || !validAuditOccurredAt(occurredAt) || (name != OperationCreated && name != OperationCancelled) {
		return nil, errors.New("operation owner audit entry is invalid")
	}
	return operationOwnerEntry{name: name, ownerID: owner, operationID: operation, occurredAt: occurredAt}, nil
}

// NewOperationTargetTerminal records a closed terminal state after the
// command store has decided it. The server marker prevents callers from
// attributing a target transition to a human actor.
func NewOperationTargetTerminal(
	actor ServerActor,
	operationID, endpointID string,
	targetState OperationTargetState,
	terminalDisposition OperationTerminalDisposition,
	occurredAt time.Time,
) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	operation, operationErr := parseCanonicalAuditUUID(operationID)
	endpoint, endpointErr := parseCanonicalAuditUUID(endpointID)
	if operationErr != nil || endpointErr != nil || !validOperationTargetState(targetState) || !validOperationTerminalDisposition(terminalDisposition) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("operation target terminal audit entry is invalid")
	}
	return operationTargetTerminalEntry{
		operationID: operation, endpointID: endpoint, targetState: targetState,
		terminalDisposition: terminalDisposition, occurredAt: occurredAt,
	}, nil
}

// NewOperationTargetDeadLettered records only the exhausted delivery attempt.
// Failure digests and the original command remain in their dedicated stores.
func NewOperationTargetDeadLettered(
	actor ServerActor,
	operationID, endpointID, deliveryAttemptID string,
	terminalDisposition OperationTerminalDisposition,
	occurredAt time.Time,
) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	operation, operationErr := parseCanonicalAuditUUID(operationID)
	endpoint, endpointErr := parseCanonicalAuditUUID(endpointID)
	attempt, attemptErr := parseCanonicalAuditUUID(deliveryAttemptID)
	if operationErr != nil || endpointErr != nil || attemptErr != nil || terminalDisposition != OperationTerminalAttemptsExhausted || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("operation target dead-letter audit entry is invalid")
	}
	return operationTargetDeadLetteredEntry{
		operationID: operation, endpointID: endpoint, deliveryAttemptID: attempt,
		terminalDisposition: terminalDisposition, occurredAt: occurredAt,
	}, nil
}

func validOperationTargetState(value OperationTargetState) bool {
	switch value {
	case OperationTargetCancelled, OperationTargetExpired, OperationTargetSucceeded,
		OperationTargetFailed, OperationTargetAuthorityRevoked:
		return true
	default:
		return false
	}
}

func validOperationTerminalDisposition(value OperationTerminalDisposition) bool {
	switch value {
	case OperationTerminalAttemptsExhausted, OperationTerminalAuthorityRevoked,
		OperationTerminalAuthorityRevokedPostconditionUnavailable, OperationTerminalCancelled,
		OperationTerminalExpired, OperationTerminalFailed, OperationTerminalLeaseLost,
		OperationTerminalPolicyChanged, OperationTerminalPolicyUnavailable,
		OperationTerminalSucceeded:
		return true
	default:
		return false
	}
}

func validAuditOccurredAt(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC
}
func NewHomebrewInventoryObservationAccepted(
	actor ServerActor,
	deviceID string,
	receiptID string,
	collectedAt time.Time,
	acceptedAt time.Time,
	projectionOutcome InventoryProjectionOutcome,
) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	device, deviceErr := parseCanonicalAuditUUID(deviceID)
	receipt, receiptErr := parseCanonicalAuditUUID(receiptID)
	if deviceErr != nil || receiptErr != nil || collectedAt.IsZero() || acceptedAt.IsZero() || !validInventoryProjectionOutcome(projectionOutcome) {
		return nil, errors.New("inventory audit entry is invalid")
	}
	return inventoryEntry{
		deviceID: device, receiptID: receipt, collectedAt: collectedAt.UTC(),
		acceptedAt: acceptedAt.UTC(), projectionOutcome: projectionOutcome,
	}, nil
}

func NewHomebrewContainmentRecorded(
	actor ServerActor,
	deviceID string,
	executionID string,
	acceptedAt time.Time,
	outcome ContainmentOutcome,
) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	device, deviceErr := parseCanonicalAuditUUID(deviceID)
	execution, executionErr := parseCanonicalAuditUUID(executionID)
	if deviceErr != nil || executionErr != nil || acceptedAt.IsZero() || !validContainmentOutcome(outcome) {
		return nil, errors.New("containment audit entry is invalid")
	}
	return containmentEntry{
		deviceID: device, executionID: execution, acceptedAt: acceptedAt.UTC(), outcome: outcome,
	}, nil
}

func validContainmentOutcome(outcome ContainmentOutcome) bool {
	switch outcome {
	case ContainmentPolicyUnavailable, ContainmentTargetDenied, ContainmentPredictionUnavailable,
		ContainmentPredictedMemberDenied, ContainmentPreStateChanged, ContainmentExecutedContained,
		ContainmentExecutedWithAdmittedDivergence, ContainmentExecutionFailedContained,
		ContainmentBreach, ContainmentUnknown:
		return true
	default:
		return false
	}
}

func validMDMProfileRemovalPayloadIdentifier(value string) bool {
	return len(value) > 0 && len(value) <= 1024 && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func parseCanonicalAuditUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, errors.New("audit identity is invalid"))
}

func (authEntry) auditEntry()                          {}
func (deviceAuthenticationAnomalyEntry) auditEntry()   {}
func (inventoryEntry) auditEntry()                     {}
func (containmentEntry) auditEntry()                   {}
func (retentionPolicyChangedEntry) auditEntry()        {}
func (exportMaterializedEntry) auditEntry()            {}
func (developmentAuthenticationEntry) auditEntry()     {}
func (operationOwnerEntry) auditEntry()                {}
func (operationDeviceSelfServiceEntry) auditEntry()    {}
func (operationScheduleOwnerEntry) auditEntry()        {}
func (operationScheduleMaterializedEntry) auditEntry() {}
func (operationScheduleTerminalEntry) auditEntry()     {}
func (operationTargetTerminalEntry) auditEntry()       {}
func (operationTargetDeadLetteredEntry) auditEntry()   {}

func validInventoryProjectionOutcome(value InventoryProjectionOutcome) bool {
	switch value {
	case InventoryProjectionBaseline, InventoryProjectionAdvancedChanged,
		InventoryProjectionAdvancedUnchanged, InventoryProjectionOutOfOrder:
		return true
	default:
		return false
	}
}

func authEvent(name FoundationEventName, actorID, subjectID string) (Entry, error) {
	subject, err := parseCanonicalAuditUUID(subjectID)
	if err != nil {
		return nil, errors.New("audit subject identity is invalid")
	}
	entry := authEntry{name: name, subject: subject}
	if actorID != "" {
		actor, err := parseCanonicalAuditUUID(actorID)
		if err != nil {
			return nil, errors.New("audit actor identity is invalid")
		}
		entry.actor = actor
	}
	return entry, nil
}

// PostgresAppender persists only the audit package's sealed event vocabulary.
// It has no transaction lifecycle, so audit writes cannot escape their owning
// business operation.
type PostgresAppender struct{}

func NewPostgresAppender() *PostgresAppender { return &PostgresAppender{} }

func (appender *PostgresAppender) Append(ctx context.Context, tx Transaction, entry Entry) error {
	if appender == nil || tx == nil || entry == nil {
		return errors.New("audit transaction and entry are required")
	}
	if delivery, ok := entry.(mdmApplicationDeliveryEntry); ok && delivery.actorKind != "" {
		if _, delegated := ctx.Value(agentUseKey{}).(uuid.UUID); delegated {
			return errors.New("automatic delivery audit cannot carry an agent use")
		}
	}
	switch typed := entry.(type) {
	case runtimeSettingEntry:
		if !validAdministrativeAuditSource(ctx, typed.fact.Session) {
			return errors.New("runtime setting audit source is unavailable")
		}
	case userOriginControlEntry:
		if !validAdministrativeAuditSource(ctx, typed.session) {
			return errors.New("user-origin control audit source is unavailable")
		}
	case outboundMailTestEntry:
		if !validAdministrativeAuditSource(ctx, typed.fact.Session) {
			return errors.New("outbound mail test audit source is unavailable")
		}
	case mdmUpdateLatestResolutionEntry:
		if !validAdministrativeAuditSource(ctx, typed.session) {
			return errors.New("enforce-latest resolution audit source is unavailable")
		}
	}
	record, err := postgresEvent(entry)
	if err != nil {
		return err
	}
	postgresTx, ok := tx.(pgx.Tx)
	if !ok {
		return errors.New("audit transaction must be a pgx transaction")
	}
	// The closed counted set is the existing human Activation Lock fact only.
	// Metadata, alarms, and unimplemented reveal classes never enter this path.
	counted := record.eventType == string(MDMActivationLockBypassRevealed)
	now := record.occurredAt
	if counted {
		now, err = lockSensitiveRevealActor(ctx, postgresTx, uuid.UUID(record.actor.Bytes))
		if err != nil {
			return err
		}
	}
	if now.IsZero() {
		now, err = storepkg.DatabaseNow(ctx, postgresTx)
		if err != nil {
			return err
		}
	}
	eventID, err := auditdb.New(postgresTx).AppendAuditEvent(ctx, auditdb.AppendAuditEventParams{
		EventType:     record.eventType,
		ActorUserID:   record.actor,
		ActorDeviceID: record.actorDevice,
		SubjectID:     record.subject,
		OccurredAt:    pgtype.Timestamptz{Time: now.UTC(), Valid: true},
		Data:          record.data,
	})
	if err != nil || !eventID.Valid {
		if err == nil {
			err = errors.New("audit event ID is unavailable")
		}
		return err
	}
	if assignment, ok := entry.(*roleAssignmentEntry); ok {
		assignment.id = uuid.UUID(eventID.Bytes)
	}
	if activity, ok := entry.(exportMaterializedEntry); ok && activity.complianceRowCount != nil {
		if _, err := postgresTx.Exec(ctx, `INSERT INTO compliance_export_audit_summaries (event_id, row_count) VALUES ($1, $2)`, eventID, *activity.complianceRowCount); err != nil {
			return err
		}
	}
	if use, ok := ctx.Value(agentUseKey{}).(uuid.UUID); ok {
		if _, err := postgresTx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES ($1,$2)`, eventID, use); err != nil {
			return err
		}
	}
	payload := []byte(fmt.Sprintf(`{"auditEventId":"%s"}`, uuid.UUID(eventID.Bytes).String()))
	outboxQueries := outboxdb.New(postgresTx)
	outboxID, err := outboxQueries.EnqueueOutboxEvent(ctx, outboxdb.EnqueueOutboxEventParams{
		Topic:       "audit.event-recorded",
		Payload:     payload,
		CreatedAt:   pgtype.Timestamptz{Time: now.UTC(), Valid: true},
		AvailableAt: pgtype.Timestamptz{Time: now.UTC(), Valid: true},
	})
	if err != nil {
		return err
	}
	if UrgentEvent(record.eventType) {
		if err := outboxQueries.MarkOutboxEventUrgent(ctx, outboxID); err != nil {
			return err
		}
	}
	if counted {
		return appender.appendSensitiveRevealBurst(ctx, postgresTx, uuid.UUID(record.actor.Bytes), now)
	}
	return nil
}

type postgresAuditRecord struct {
	eventType   string
	actor       pgtype.UUID
	actorDevice pgtype.UUID
	subject     pgtype.UUID
	occurredAt  time.Time
	data        []byte
}

func postgresEvent(entry Entry) (postgresAuditRecord, error) {
	switch typed := entry.(type) {
	case homebrewClearanceEntry:
		return typed.record()
	case customAttributeDefinitionsPublishedEntry:
		return typed.record()
	case customRoleEntry:
		return typed.record()
	case userDeviceScopeEntry:
		return typed.record()
	case accessDeliveryDecisionEntry:
		return typed.record()
	case accessPlanConfirmedEntry:
		return typed.record()
	case accessReleaseGainsEntry:
		return typed.record()
	case sessionElevationEndedEntry:
		return typed.record()
	case userEnrolmentEntry:
		return typed.record()
	case deviceGroupChangeEntry:
		return typed.record()
	case deviceGroupRuleEntry:
		return typed.record()
	case libraryRemovalEntry:
		return typed.record()
	case oidcEmergencyEntry:
		return typed.record()
	case *roleAssignmentEntry:
		return typed.record()
	case roleFirstUseEntry:
		return typed.record()
	case oidcProvisioningEntry:
		return typed.record()
	case reportScheduleEntry:
		return typed.record(), nil
	case scimEntry:
		return typed.record()
	case sensitiveRevealBurstEntry:
		return typed.record()
	case configurationView:
		return typed.record()
	case mdmDeclarationRevisionValuesReadEntry:
		return typed.record()
	case endpointSecretMetadataReadEntry:
		return typed.record()
	case mdmBaselineEntry:
		return typed.record()
	case mdmUpdateLatestEntry:
		return typed.record()
	case mdmUpdateLatestResolutionEntry:
		return typed.record()
	case postureExceptionEntry:
		return typed.record()
	case postureRuleSwitchEntry:
		return typed.record()
	case postureDeviceNonCompliantEntry:
		return typed.record()
	case postureRecoveryEntry:
		return typed.record()
	case postureExpiryEntry:
		return typed.record()
	case postureIOSUpdateDelayEntry:
		return typed.record()
	case postureMacOSUpdateDelayEntry:
		return typed.record()
	case mdmServiceCertificateEntry:
		return typed.record()
	case identityReplacementRequested:
		return typed.record()
	case acmeIdentityIssued:
		return typed.record()
	case serviceLeaf:
		return typed.record()
	case mdmServiceCAEntry:
		return typed.record()
	case mdmEnrolmentIssuerEntry:
		return typed.record()
	case externalIdentityIssued:
		return typed.record()
	case mdmMigrationWaveEntry:
		return typed.record()
	case mdmEnrolmentLifecycleEntry:
		return typed.record()
	case mdmEnrolmentLinkEntry:
		return typed.record()
	case mdmInactiveRetirementSettingsEntry:
		return typed.record()
	case mdmDeclarationRenamedEntry:
		return typed.record()
	case profileDownloadEntry:
		return typed.record()
	case mdmProfileRoutingEntry:
		return postgresMDMProfileRoutingEvent(typed)
	case mdmAgentRolloutEntry:
		return typed.record()
	case policySigningKeyEntry:
		return typed.record()
	case mdmLayerControlEntry:
		return typed.record()
	case mdmLayerCompositionEntry:
		return typed.record()
	case brewfileSourceRevisedEntry:
		return postgresBrewfileSourceRevisedEvent(typed)
	case advisoryRiskAcceptedEntry:
		return typed.record()
	case customAttributeValueChangedEntry:
		return typed.record()
	case gitProposalEntry:
		return typed.record()
	case fleetConfigResourceAppliedEntry:
		return typed.record()
	case policyActivatedByAPITokenEntry:
		return typed.record()
	case foundationEntry:
		switch typed.name {
		case FoundationStarted:
			return postgresAuditRecord{eventType: string(typed.name), data: []byte(`{}`)}, nil
		default:
			return postgresAuditRecord{}, errors.New("audit entry is invalid")
		}
	case authEntry:
		switch typed.name {
		case UserAuthenticated, OIDCFirstOwnerGranted,
			DeviceEnrollmentApproved, DeviceEnrollmentRejected, DeviceEnrollmentCompleted,
			DeviceKeyRotated, DeviceAuthorityRevoked, PolicyActivated,
			HomebrewMirrorAssignmentPublished, HomebrewMirrorAssignmentWithdrawn, UserRoleChanged, UserDisabled, UserReinstated,
			UserRemoved, ExportDownloaded, OnboardingDismissed:
		default:
			return postgresAuditRecord{}, errors.New("audit entry is invalid")
		}
		actor := pgtype.UUID{}
		if typed.actor != uuid.Nil {
			actor = pgtype.UUID{Bytes: typed.actor, Valid: true}
		}
		return postgresAuditRecord{eventType: string(typed.name), actor: actor, subject: pgtype.UUID{Bytes: typed.subject, Valid: true}, data: []byte(`{}`)}, nil
	case deviceAuthenticationAnomalyEntry:
		ceremony, expected, observed, ok := deviceAuthenticationAnomalyFacts(typed.class)
		if !ok || !validDeviceAuthenticationAnomalyDisposition(typed.class, typed.disposition) || typed.deviceID == uuid.Nil || typed.keyID == uuid.Nil {
			return postgresAuditRecord{}, errors.New("device authentication anomaly audit entry is invalid")
		}
		var challengeID, operationID *string
		if typed.challengeID != uuid.Nil && typed.operationID == uuid.Nil && (validSessionAuthenticationAnomalyClass(typed.class) || typed.class == DeviceAuthenticationEnrolmentKeyHeld) {
			value := typed.challengeID.String()
			challengeID = &value
		} else if typed.operationID != uuid.Nil && typed.challengeID == uuid.Nil && validRotationAuthenticationAnomalyClass(typed.class) {
			value := typed.operationID.String()
			operationID = &value
		} else {
			return postgresAuditRecord{}, errors.New("device authentication anomaly audit identity is invalid")
		}
		data, err := json.Marshal(struct {
			SchemaVersion uint64                                 `json:"schemaVersion"`
			AnomalyClass  DeviceAuthenticationAnomalyClass       `json:"anomalyClass"`
			Ceremony      string                                 `json:"ceremony"`
			Expected      string                                 `json:"expected"`
			Observed      string                                 `json:"observed"`
			Disposition   DeviceAuthenticationAnomalyDisposition `json:"disposition"`
			DeviceID      string                                 `json:"deviceId"`
			KeyID         string                                 `json:"keyId"`
			ChallengeID   *string                                `json:"challengeId"`
			OperationID   *string                                `json:"operationId"`
		}{
			SchemaVersion: 1, AnomalyClass: typed.class, Ceremony: ceremony,
			Expected: expected, Observed: observed, Disposition: typed.disposition,
			DeviceID: typed.deviceID.String(), KeyID: typed.keyID.String(),
			ChallengeID: challengeID, OperationID: operationID,
		})
		if err != nil {
			return postgresAuditRecord{}, errors.New("device authentication anomaly audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(DeviceAuthenticationAnomaly),
			subject:   pgtype.UUID{Bytes: typed.deviceID, Valid: true},
			data:      data,
		}, nil
	case deviceRetirementEntry:
		data, err := json.Marshal(struct {
			RetiredCount uint64 `json:"retiredCount"`
		}{RetiredCount: typed.retiredCount})
		if err != nil {
			return postgresAuditRecord{}, errors.New("device retirement audit data is invalid")
		}
		return postgresAuditRecord{eventType: string(DeviceRetirementCompleted), actor: pgtype.UUID{Bytes: typed.actor, Valid: true}, data: data}, nil
	case deviceStoppedReportingEntry:
		return postgresAuditRecord{eventType: string(DeviceStoppedReporting), subject: pgtype.UUID{Bytes: typed.deviceID, Valid: true}, occurredAt: typed.occurredAt, data: []byte(`{}`)}, nil
	case mdmPushEnrolmentEntry:
		if typed.enrolmentID == uuid.Nil || !validAuditOccurredAt(typed.occurredAt) {
			return postgresAuditRecord{}, errors.New("MDM push enrolment audit entry is invalid")
		}
		data := struct {
			InactivityStartedAt string `json:"inactivityStartedAt,omitempty"`
			MissingSince        string `json:"missingSince,omitempty"`
			Topic               string `json:"topic,omitempty"`
			TokenUpdateTally    int    `json:"tokenUpdateTally,omitempty"`
		}{}
		switch typed.name {
		case MDMPushTokenDead:
		case MDMEnrolmentInactive:
			if !validAuditOccurredAt(typed.inactivityStartedAt) || typed.occurredAt.Before(typed.inactivityStartedAt) {
				return postgresAuditRecord{}, errors.New("MDM inactivity audit entry is invalid")
			}
			data.InactivityStartedAt = typed.inactivityStartedAt.UTC().Format(time.RFC3339Nano)
		case MDMBootstrapTokenMissing:
			if !validAuditOccurredAt(typed.missingSince) || typed.occurredAt.Before(typed.missingSince) {
				return postgresAuditRecord{}, errors.New("MDM bootstrap-token audit entry is invalid")
			}
			data.MissingSince = typed.missingSince.UTC().Format(time.RFC3339Nano)
		case MDMPushRoutingFailure:
			if typed.routingTopic == "" || typed.tokenUpdateTally < 1 {
				return postgresAuditRecord{}, errors.New("MDM routing audit entry is invalid")
			}
			data.Topic = typed.routingTopic
			data.TokenUpdateTally = typed.tokenUpdateTally
		default:
			return postgresAuditRecord{}, errors.New("MDM push audit entry is invalid")
		}
		encoded, err := json.Marshal(data)
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM push audit data is invalid")
		}
		return postgresAuditRecord{eventType: string(typed.name), subject: pgtype.UUID{Bytes: typed.enrolmentID, Valid: true}, occurredAt: typed.occurredAt, data: encoded}, nil
	case mdmPushCertificateEntry:
		if !validAuditOccurredAt(typed.expiresAt) || !validAuditOccurredAt(typed.occurredAt) {
			return postgresAuditRecord{}, errors.New("MDM push certificate audit entry is invalid")
		}
		if (typed.name != MDMPushCertificateExpiring && typed.name != MDMPushCertificateRejected) || typed.cause == "" {
			return postgresAuditRecord{}, errors.New("MDM push certificate audit entry is invalid")
		}
		data, err := json.Marshal(struct {
			ExpiresAt string `json:"expiresAt"`
			Cause     string `json:"cause"`
		}{ExpiresAt: typed.expiresAt.UTC().Format(time.RFC3339Nano), Cause: typed.cause})
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM push certificate audit data is invalid")
		}
		return postgresAuditRecord{eventType: string(typed.name), occurredAt: typed.occurredAt, data: data}, nil
	case mdmProfileRemovalRequestedEntry:
		if typed.ownerID == uuid.Nil || typed.enrolmentID == uuid.Nil || typed.commandUUID == uuid.Nil || !validMDMProfileRemovalPayloadIdentifier(typed.payloadIdentifier) || !validAuditOccurredAt(typed.occurredAt) {
			return postgresAuditRecord{}, errors.New("MDM profile removal audit entry is invalid")
		}
		data, err := json.Marshal(struct {
			PayloadIdentifier string `json:"payloadIdentifier"`
			CommandUUID       string `json:"commandUuid"`
		}{
			PayloadIdentifier: typed.payloadIdentifier,
			CommandUUID:       typed.commandUUID.String(),
		})
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM profile removal audit data is invalid")
		}
		return postgresAuditRecord{
			eventType:  string(MDMProfileRemovalRequested),
			actor:      pgtype.UUID{Bytes: typed.ownerID, Valid: true},
			subject:    pgtype.UUID{Bytes: typed.enrolmentID, Valid: true},
			occurredAt: typed.occurredAt,
			data:       data,
		}, nil
	case mdmDeclarationSavedEntry:
		if typed.actor == uuid.Nil || typed.enrolment == uuid.Nil || typed.declaration == uuid.Nil || typed.revision == uuid.Nil || !validDeclarationToken(typed.serverToken) || !validAuditOccurredAt(typed.occurredAt) {
			return postgresAuditRecord{}, errors.New("MDM declaration saved audit entry is invalid")
		}
		data, err := json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			DeclarationID string `json:"declarationId"`
			RevisionID    string `json:"revisionId"`
			ServerToken   string `json:"serverToken"`
		}{SchemaVersion: 1, DeclarationID: typed.declaration.String(), RevisionID: typed.revision.String(), ServerToken: typed.serverToken})
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM declaration saved audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(MDMDeclarationSaved), actor: pgtype.UUID{Bytes: typed.actor, Valid: true},
			subject: pgtype.UUID{Bytes: typed.enrolment, Valid: true}, occurredAt: typed.occurredAt, data: data,
		}, nil
	case mdmDeclarationAssignmentEntry:
		if typed.actor == uuid.Nil || typed.enrolment == uuid.Nil || typed.declaration == uuid.Nil || !validAuditOccurredAt(typed.occurredAt) || (typed.name != MDMDeclarationAssigned && typed.name != MDMDeclarationUnassigned) {
			return postgresAuditRecord{}, errors.New("MDM declaration assignment audit entry is invalid")
		}
		data, err := json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			DeclarationID string `json:"declarationId"`
		}{SchemaVersion: 1, DeclarationID: typed.declaration.String()})
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM declaration assignment audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(typed.name), actor: pgtype.UUID{Bytes: typed.actor, Valid: true},
			subject: pgtype.UUID{Bytes: typed.enrolment, Valid: true}, occurredAt: typed.occurredAt, data: data,
		}, nil
	case mdmDeclarativeEnablementEntry:
		if typed.actor == uuid.Nil || typed.enrolment == uuid.Nil || typed.command == uuid.Nil || !validDeclarationToken(typed.declarationsToken) || !validAuditOccurredAt(typed.occurredAt) {
			return postgresAuditRecord{}, errors.New("MDM declarative enablement audit entry is invalid")
		}
		data, err := json.Marshal(struct {
			SchemaVersion     uint8  `json:"schemaVersion"`
			CommandUUID       string `json:"commandUuid"`
			DeclarationsToken string `json:"declarationsToken"`
			NewlyEnabled      bool   `json:"newlyEnabled"`
			Irreversible      bool   `json:"irreversible"`
		}{SchemaVersion: 1, CommandUUID: typed.command.String(), DeclarationsToken: typed.declarationsToken, NewlyEnabled: typed.newlyEnabled, Irreversible: true})
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM declarative enablement audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(MDMDeclarativeEnablementRequested), actor: pgtype.UUID{Bytes: typed.actor, Valid: true},
			subject: pgtype.UUID{Bytes: typed.enrolment, Valid: true}, occurredAt: typed.occurredAt, data: data,
		}, nil
	case mdmSettingsCommandEntry:
		return postgresMDMSettingsCommand(typed)
	case mdmApplicationDeliveryEntry:
		return typed.record()
	case deviceAttachmentEntry:
		return typed.record()
	case deviceMessageEntry:
		return typed.record()
	case mdmAppSessionEntry:
		return typed.record()
	case deviceDetailsEntry:
		return typed.record()
	case deviceErasedEntry:
		return typed.record()
	case deviceDirectoryAssignmentEntry:
		return typed.record()
	case mdmDeviceMetadataEntry:
		return typed.recordValue, nil
	case mdmSelfServiceEntry:
		return typed.record()
	case mdmSelfServiceFailureEntry:
		return typed.record()
	case mdmLicensedSelfServiceEntry:
		return typed.record()
	case mdmPackageCatalogueEntry:
		return typed.record()
	case managedScriptEntry:
		return typed.record()
	case versionLockGroupLockEntry:
		return typed.record()
	case packageTaxonomyOverrideEntry:
		return typed.record()
	case runtimeSettingEntry:
		return typed.record()
	case outboundMailTestEntry:
		return typed.record()
	case userOriginControlEntry:
		return typed.record()
	case auditStreamEntry:
		return typed.record()
	case mdmConfigurationWithdrawalEntry:
		return postgresMDMConfigurationWithdrawal(typed)
	case mdmADEReleaseTimedOutEntry:
		return typed.record()
	case mdmAppleBusinessActivityEntry:
		return typed.record()
	case adeSignInEntry:
		return typed.record()
	case accountDrivenEntry:
		return typed.record()
	case mdmADEProfileChangeEntry:
		return typed.record()
	case mdmADEProfileDefaultEntry:
		return typed.record()
	case betaChoiceEntry:
		return typed.record()
	case mdmADEManualSyncEntry:
		return typed.record()
	case mdmRebindRequestEntry:
		return typed.record()
	case mdmRebindRefusedEntry:
		return typed.record()
	case mdmChannelReleasedEntry:
		return typed.record()
	case mdmFirstHoldEndedEntry:
		return typed.record()
	case mdmRemoteOperationEntry:
		return postgresMDMRemoteOperation(typed)
	case mdmAppsBooksRemovalEntry:
		return typed.record()
	case mdmCommandCancelledEntry:
		return postgresMDMCommandCancelled(typed)
	case mdmLostModeEntry:
		return postgresMDMLostMode(typed)
	case mdmDestructiveEntry:
		return postgresMDMDestructive(typed)
	case mdmLocationReadEntry:
		return postgresMDMLocationRead(typed)
	case mdmActivationLockEntry:
		return typed.record()
	case mdmRecoveryLockEntry:
		return typed.record()
	case mdmLocalAdminEntry:
		return typed.record()
	case mdmDeclarativeSyncRequestedEntry:
		if typed.actor == uuid.Nil || typed.enrolment == uuid.Nil || typed.command == uuid.Nil || !validDeclarationToken(typed.declarationsToken) || !validAuditOccurredAt(typed.occurredAt) {
			return postgresAuditRecord{}, errors.New("MDM declarative sync audit entry is invalid")
		}
		data, err := json.Marshal(struct {
			SchemaVersion     uint8  `json:"schemaVersion"`
			CommandUUID       string `json:"commandUuid"`
			DeclarationsToken string `json:"declarationsToken"`
		}{SchemaVersion: 1, CommandUUID: typed.command.String(), DeclarationsToken: typed.declarationsToken})
		if err != nil {
			return postgresAuditRecord{}, errors.New("MDM declarative sync audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(MDMDeclarativeSyncRequested), actor: pgtype.UUID{Bytes: typed.actor, Valid: true},
			subject: pgtype.UUID{Bytes: typed.enrolment, Valid: true}, occurredAt: typed.occurredAt, data: data,
		}, nil
	case userDisplayNameEntry:
		return postgresUserDisplayNameEvent(typed)
	case preauthorizedEnrollmentEntry:
		return postgresPreauthorizedEnrollmentEvent(typed)
	case developmentAuthenticationEntry:
		data, err := json.Marshal(struct {
			Outcome DevelopmentAuthenticationOutcome `json:"outcome"`
		}{Outcome: typed.outcome})
		if err != nil {
			return postgresAuditRecord{}, errors.New("development authentication audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(DevelopmentAuthenticationUsed),
			subject:   pgtype.UUID{Bytes: typed.ownerID, Valid: true},
			data:      data,
		}, nil
	case exportMaterializedEntry:
		eventType := ExportMaterialized
		if typed.downloaded {
			eventType = ExportDownloaded
		}
		return postgresAuditRecord{
			eventType: string(eventType), actor: pgtype.UUID{Bytes: typed.actorUserID, Valid: true},
			subject: pgtype.UUID{Bytes: typed.exportID, Valid: true}, occurredAt: typed.occurredAt, data: []byte(`{}`),
		}, nil
	case inventoryEntry:
		data, err := json.Marshal(struct {
			SchemaVersion     uint8                      `json:"schemaVersion"`
			ReceiptID         string                     `json:"receiptId"`
			CollectedAt       string                     `json:"collectedAt"`
			AcceptedAt        string                     `json:"acceptedAt"`
			ProjectionOutcome InventoryProjectionOutcome `json:"projectionOutcome"`
		}{
			SchemaVersion: 1, ReceiptID: typed.receiptID.String(),
			CollectedAt:       typed.collectedAt.Format(time.RFC3339Nano),
			AcceptedAt:        typed.acceptedAt.Format(time.RFC3339Nano),
			ProjectionOutcome: typed.projectionOutcome,
		})
		if err != nil {
			return postgresAuditRecord{}, errors.New("inventory audit data is invalid")
		}
		return postgresAuditRecord{
			eventType:  string(HomebrewInventoryAccepted),
			subject:    pgtype.UUID{Bytes: typed.deviceID, Valid: true},
			occurredAt: typed.acceptedAt,
			data:       data,
		}, nil
	case packageLocalCommandEntry:
		return typed.postgresRecord()
	case containmentEntry:
		data, err := json.Marshal(struct {
			ExecutionID string             `json:"executionId"`
			Outcome     ContainmentOutcome `json:"outcome"`
		}{ExecutionID: typed.executionID.String(), Outcome: typed.outcome})
		if err != nil {
			return postgresAuditRecord{}, errors.New("containment audit data is invalid")
		}
		eventType := HomebrewContainmentRecorded
		if typed.outcome == ContainmentBreach || typed.outcome == ContainmentUnknown {
			eventType = HomebrewContainmentViolation
		}
		return postgresAuditRecord{
			eventType:  string(eventType),
			subject:    pgtype.UUID{Bytes: typed.deviceID, Valid: true},
			occurredAt: typed.acceptedAt,
			data:       data,
		}, nil
	case deviceUpdateRingAssignedEntry:
		data, err := json.Marshal(struct {
			Ring string `json:"ring"`
		}{Ring: typed.ring})
		if err != nil {
			return postgresAuditRecord{}, errors.New("device update ring assignment audit data is invalid")
		}
		return postgresAuditRecord{
			eventType:  string(DeviceUpdateRingAssigned),
			actor:      pgtype.UUID{Bytes: typed.actorUserID, Valid: true},
			subject:    pgtype.UUID{Bytes: typed.deviceID, Valid: true},
			occurredAt: typed.occurredAt,
			data:       data,
		}, nil
	case diagnosticsLevelsChangedEntry:
		data, err := json.Marshal(struct {
			Scope    DiagnosticsLevelScope    `json:"scope"`
			Mutation DiagnosticsLevelMutation `json:"mutation"`
		}{Scope: typed.scope, Mutation: typed.mutation})
		if err != nil {
			return postgresAuditRecord{}, errors.New("diagnostics levels audit data is invalid")
		}
		subject := pgtype.UUID{}
		if typed.deviceID != uuid.Nil {
			subject = pgtype.UUID{Bytes: typed.deviceID, Valid: true}
		}
		return postgresAuditRecord{
			eventType:  string(DiagnosticsLevelsChanged),
			actor:      pgtype.UUID{Bytes: typed.actorUserID, Valid: true},
			subject:    subject,
			occurredAt: typed.occurredAt,
			data:       data,
		}, nil
	case retentionMaintenanceEntry:
		data, err := json.Marshal(struct {
			SchemaVersion uint8  `json:"schemaVersion"`
			RunID         string `json:"runId"`
			Class         string `json:"class"`
			CutoffAt      string `json:"cutoffAt"`
			AffectedCount int64  `json:"affectedCount"`
			CompletedAt   string `json:"completedAt"`
		}{
			SchemaVersion: 1,
			RunID:         typed.runID.String(),
			Class:         string(typed.class),
			CutoffAt:      typed.cutoffAt.Format(time.RFC3339Nano),
			AffectedCount: typed.affectedCount,
			CompletedAt:   typed.completedAt.Format(time.RFC3339Nano),
		})
		if err != nil {
			return postgresAuditRecord{}, errors.New("retention maintenance audit data is invalid")
		}
		return postgresAuditRecord{
			eventType:  "retention.maintenance.completed",
			occurredAt: typed.completedAt,
			data:       data,
		}, nil
	case retentionPolicyChangedEntry:
		data, err := json.Marshal(struct {
			Revision uint64 `json:"revision"`
		}{Revision: typed.revision})
		if err != nil {
			return postgresAuditRecord{}, errors.New("retention policy changed audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(RetentionPolicyChanged), actor: pgtype.UUID{Bytes: typed.actorUserID, Valid: true},
			occurredAt: typed.occurredAt, data: data,
		}, nil
	case operationOwnerEntry:
		if typed.name != OperationCreated && typed.name != OperationCancelled {
			return postgresAuditRecord{}, errors.New("operation owner audit entry is invalid")
		}
		return postgresAuditRecord{
			eventType: string(typed.name), actor: pgtype.UUID{Bytes: typed.ownerID, Valid: true},
			subject: pgtype.UUID{Bytes: typed.operationID, Valid: true}, occurredAt: typed.occurredAt,
			data: []byte(`{}`),
		}, nil
	case operationScheduleOwnerEntry:
		if typed.name != OperationScheduleCreated && typed.name != OperationScheduleCancelled {
			return postgresAuditRecord{}, errors.New("operation schedule owner audit entry is invalid")
		}
		return postgresAuditRecord{
			eventType: string(typed.name), actor: pgtype.UUID{Bytes: typed.actorID, Valid: true},
			subject: pgtype.UUID{Bytes: typed.scheduleID, Valid: true}, occurredAt: typed.occurredAt, data: []byte(`{}`),
		}, nil
	case operationScheduleMaterializedEntry:
		data, err := json.Marshal(struct {
			OperationID *uuid.UUID `json:"operationId,omitempty"`
			CampaignID  *uuid.UUID `json:"campaignId,omitempty"`
		}{OperationID: typed.operationID, CampaignID: typed.campaignID})
		if err != nil {
			return postgresAuditRecord{}, errors.New("operation schedule materialized audit data is invalid")
		}
		return postgresAuditRecord{eventType: string(OperationScheduleMaterialized), subject: pgtype.UUID{Bytes: typed.scheduleID, Valid: true}, occurredAt: typed.occurredAt, data: data}, nil
	case operationScheduleTerminalEntry:
		data, err := json.Marshal(struct {
			Reason OperationScheduleTerminalReason `json:"reason"`
		}{Reason: typed.reason})
		if err != nil {
			return postgresAuditRecord{}, errors.New("operation schedule terminal audit data is invalid")
		}
		name := OperationScheduleFailed
		if typed.state == OperationScheduleExpiredState {
			name = OperationScheduleExpired
		}
		return postgresAuditRecord{eventType: string(name), subject: pgtype.UUID{Bytes: typed.scheduleID, Valid: true}, occurredAt: typed.occurredAt, data: data}, nil
	case operationDeviceSelfServiceEntry:
		return postgresAuditRecord{
			eventType:   string(OperationCreated),
			actorDevice: pgtype.UUID{Bytes: typed.deviceID, Valid: true},
			subject:     pgtype.UUID{Bytes: typed.operationID, Valid: true},
			occurredAt:  typed.occurredAt,
			data:        []byte(`{}`),
		}, nil
	case operationTargetTerminalEntry:
		data, err := json.Marshal(struct {
			OperationID         string                       `json:"operationId"`
			TargetState         OperationTargetState         `json:"targetState"`
			TerminalDisposition OperationTerminalDisposition `json:"terminalDisposition"`
		}{
			OperationID: typed.operationID.String(), TargetState: typed.targetState,
			TerminalDisposition: typed.terminalDisposition,
		})
		if err != nil {
			return postgresAuditRecord{}, errors.New("operation target terminal audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(OperationTargetTerminal), subject: pgtype.UUID{Bytes: typed.endpointID, Valid: true},
			occurredAt: typed.occurredAt, data: data,
		}, nil
	case operationTargetDeadLetteredEntry:
		data, err := json.Marshal(struct {
			OperationID         string                       `json:"operationId"`
			DeliveryAttemptID   string                       `json:"deliveryAttemptId"`
			TerminalDisposition OperationTerminalDisposition `json:"terminalDisposition"`
		}{
			OperationID: typed.operationID.String(), DeliveryAttemptID: typed.deliveryAttemptID.String(),
			TerminalDisposition: typed.terminalDisposition,
		})
		if err != nil {
			return postgresAuditRecord{}, errors.New("operation target dead-letter audit data is invalid")
		}
		return postgresAuditRecord{
			eventType: string(OperationTargetDeadLettered), subject: pgtype.UUID{Bytes: typed.endpointID, Valid: true},
			occurredAt: typed.occurredAt, data: data,
		}, nil
	default:
		return postgresAuditRecord{}, errors.New("audit entry is invalid")
	}
}
