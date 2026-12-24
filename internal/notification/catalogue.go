// Package notification owns the closed notification event catalogue and egress boundary.
package notification

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type EventType string

const (
	SensitiveRevealBurst          EventType = "sensitive.reveal.burst"
	SensitiveValueRead            EventType = "sensitive.value.read"
	OperationFailed               EventType = "operation.failed"
	MDMADEDeviceSyncFailed        EventType = "mdm.ade.sync-failed"
	EndpointEnrolled              EventType = "endpoint.enrolled"
	EndpointRetired               EventType = "endpoint.retired"
	EndpointAuthenticationAnomaly EventType = "endpoint.authentication-anomaly"
	EndpointStoppedReporting      EventType = "endpoint.stopped-reporting"
	OperationDeadLettered         EventType = "operation.dead-lettered"
	AdvisoryProviderFailed        EventType = "advisory.provider-failed"
	AdvisoryProviderStale         EventType = "advisory.provider-stale"
	VulnerabilityCriticalFound    EventType = "vulnerability.critical-found"
	// VulnerabilityRemediationOverdue fires at most once per advisory refresh,
	// when an open finding crossed its Owner-set remediation deadline since
	// the previous overdue notification.
	VulnerabilityRemediationOverdue EventType = "vulnerability.remediation-overdue"
	VulnerabilityRiskExpired        EventType = "vulnerability.risk-expired"
	MDMPushTokenDead                EventType = "mdm.push.token-dead" //nolint:gosec // Stable event name.
	MDMEnrolmentInactive            EventType = "mdm.enrolment.inactive"
	MDMPushRoutingFailure           EventType = "mdm.push.routing-failure"
	MDMDeviceCertificateExpiry      EventType = "mdm.device-certificate.expiry"
	// MDMEnrolmentIssuerUnavailable fires once when the operator's own CA stops
	// issuing enrolment identities, and again only after it has issued since.
	MDMEnrolmentIssuerUnavailable EventType = "mdm.enrolment-issuer.unavailable"
	// MDMEnrolmentIssuerRevocationDue fires once per certificate that CA issued
	// and BrewMDM did not accept, so an Owner can revoke it there.
	MDMEnrolmentIssuerRevocationDue EventType = "mdm.enrolment-issuer.revocation-due"
	MDMCredentialExpiring           EventType = "mdm.credential.expiring"                //nolint:gosec // Stable event name.
	MDMBootstrapTokenMissing        EventType = "mdm.bootstrap-token.missing"            //nolint:gosec // Stable event name.
	MDMActivationLockBypassMissed   EventType = "mdm.activation-lock.bypass-code-missed" //nolint:gosec // Stable event name.
	// MDMFileVaultRotationAlarm fires once per due cycle when a scheduled
	// FileVault recovery key rotation failed or is overdue (BMC-0385).
	MDMFileVaultRotationAlarm EventType = "mdm.filevault.rotation-alarm"
	// MDMFileVaultRotationFailed reports a device refusing a key rotation.
	MDMFileVaultRotationFailed EventType = "mdm.filevault.rotation-failed"
	// PostureDeviceNonCompliant fires once each time a device's posture verdict
	// changes to non-compliant. It reports; nothing on the device changes.
	PostureDeviceNonCompliant EventType = "posture.device.non-compliant"
	PostureDeviceRecovered    EventType = "posture.device.recovered"
	PostureExceptionExpired   EventType = "posture.exception.expired"

	// Automation events (#1604): a receiver can act on each one because its
	// event record names the device, enrolment, operation or group it is about.
	OperationCompleted EventType = "operation.completed"
	EndpointUnenrolled EventType = "endpoint.unenrolled"
	InventoryChanged   EventType = "inventory.changed"
	GroupMemberJoined  EventType = "group.member-joined"
	GroupMemberLeft    EventType = "group.member-left"

	// Emergency Owner events (#1666) are high severity: every sign-in or
	// elevation of the configured emergency identity, and every verified
	// assertion of its reserved subject that was refused.
	EmergencyAccessUsed   EventType = "security.emergency-access.used"
	EmergencyAccessDenied EventType = "security.emergency-access.denied"
	// An MDM command reached its terminal state on a device: completed when
	// the device acknowledged it, failed when it answered Error or
	// CommandFormatError. The record names the command and its enrolment.
	MDMCommandCompleted EventType = "mdm.command.completed"
	MDMCommandFailed    EventType = "mdm.command.failed"

	// Purchasing expiry alarms (#2943): fired once per device, kind and end
	// date when warranty_end or lease_end falls within the configured notice window.
	DeviceWarrantyEnding EventType = "device.warranty.ending"
	DeviceLeaseEnding    EventType = "device.lease.ending"

	// Software catalogue and delivery lifecycle events (#2904).
	CatalogueRequestAwaitingApproval EventType = "catalogue.request-awaiting-approval"
	CatalogueDeliveryFailed          EventType = "catalogue.delivery-failed"
	CatalogueRetryExhausted          EventType = "catalogue.retry-exhausted"

	// Migration wave events (#4381): devices of an open wave turned to failed,
	// or the wave has no waiting device left.
	MigrationWaveDevicesFailed EventType = "mdm.migration-wave.devices-failed"
	MigrationWaveFinished      EventType = "mdm.migration-wave.finished"
)

var cataloguedEvents = map[EventType]struct{}{
	SensitiveRevealBurst:             {},
	SensitiveValueRead:               {},
	OperationFailed:                  {},
	MDMADEDeviceSyncFailed:           {},
	EndpointEnrolled:                 {},
	EndpointRetired:                  {},
	EndpointAuthenticationAnomaly:    {},
	EndpointStoppedReporting:         {},
	OperationDeadLettered:            {},
	AdvisoryProviderFailed:           {},
	AdvisoryProviderStale:            {},
	VulnerabilityCriticalFound:       {},
	VulnerabilityRemediationOverdue:  {},
	VulnerabilityRiskExpired:         {},
	MDMPushTokenDead:                 {},
	MDMEnrolmentInactive:             {},
	MDMPushRoutingFailure:            {},
	MDMCredentialExpiring:            {},
	MDMDeviceCertificateExpiry:       {},
	MDMEnrolmentIssuerUnavailable:    {},
	MDMEnrolmentIssuerRevocationDue:  {},
	MDMBootstrapTokenMissing:         {},
	MDMActivationLockBypassMissed:    {},
	MDMFileVaultRotationAlarm:        {},
	MDMFileVaultRotationFailed:       {},
	PostureDeviceNonCompliant:        {},
	PostureDeviceRecovered:           {},
	PostureExceptionExpired:          {},
	OperationCompleted:               {},
	EndpointUnenrolled:               {},
	InventoryChanged:                 {},
	GroupMemberJoined:                {},
	GroupMemberLeft:                  {},
	EmergencyAccessUsed:              {},
	EmergencyAccessDenied:            {},
	MDMCommandCompleted:              {},
	MDMCommandFailed:                 {},
	DeviceWarrantyEnding:             {},
	DeviceLeaseEnding:                {},
	CatalogueRequestAwaitingApproval: {},
	CatalogueDeliveryFailed:          {},
	CatalogueRetryExhausted:          {},
	MigrationWaveDevicesFailed:       {},
	MigrationWaveFinished:            {},
}

// Publisher is the narrow producer seam for any managed subject. A future MDM
// producer publishes one closed event type and opaque record ID through this
// same interface; it never gains sink or delivery authority.
type Publisher interface {
	Publish(context.Context, EventType, string) error
}

// TransactionalPublisher publishes through a caller-owned transaction. The
// caller controls commit and rollback so source records, delivery accounting,
// and outbox intents become one durable unit.
type TransactionalPublisher interface {
	Publisher
	PublishInTx(context.Context, pgx.Tx, EventType, string) error
}

func KnownEvent(event EventType) bool {
	_, ok := cataloguedEvents[event]
	return ok
}
