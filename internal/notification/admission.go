package notification

import "github.com/m7kni/brewmdm-control-plane/internal/outbox"

// admissionClass ranks events for the fleet-wide delivery bound. Every class
// shares one per-minute count but has its own ceiling on it, and a higher
// class's ceiling is higher by that class's reserve. A lower class stops at its
// own ceiling, so its volume can never use up a higher class's reserve.
type admissionClass int

const (
	// admitRoutine is an outcome or a change that fleet activity produces in
	// volume.
	admitRoutine admissionClass = iota + 1
	// admitAlarm needs attention, but devices, jobs or automation can raise it
	// in bulk.
	admitAlarm
	// admitSecurity reports use of the emergency Owner account or a burst of
	// secret reveals. Nothing the fleet does can raise it in bulk.
	admitSecurity
)

// eventAdmission gives every catalogued event its class.
var eventAdmission = map[EventType]admissionClass{
	EmergencyAccessUsed:   admitSecurity,
	EmergencyAccessDenied: admitSecurity,
	SensitiveRevealBurst:  admitSecurity,

	SensitiveValueRead:              admitAlarm,
	EndpointAuthenticationAnomaly:   admitAlarm,
	EndpointStoppedReporting:        admitAlarm,
	AdvisoryProviderFailed:          admitAlarm,
	AdvisoryProviderStale:           admitAlarm,
	VulnerabilityCriticalFound:      admitAlarm,
	VulnerabilityRemediationOverdue: admitAlarm,
	VulnerabilityRiskExpired:        admitAlarm,
	MDMADEDeviceSyncFailed:          admitAlarm,
	MDMPushTokenDead:                admitAlarm,
	MDMEnrolmentInactive:            admitAlarm,
	MDMPushRoutingFailure:           admitAlarm,
	MDMCredentialExpiring:           admitAlarm,
	MDMDeviceCertificateExpiry:      admitAlarm,
	MDMEnrolmentIssuerUnavailable:   admitAlarm,
	MDMEnrolmentIssuerRevocationDue: admitAlarm,
	MDMBootstrapTokenMissing:        admitAlarm,
	MDMActivationLockBypassMissed:   admitAlarm,
	MDMFileVaultRotationAlarm:       admitAlarm,
	MDMFileVaultRotationFailed:      admitAlarm,
	PostureDeviceNonCompliant:       admitAlarm,
	PostureExceptionExpired:         admitAlarm,
	DeviceWarrantyEnding:            admitAlarm,
	DeviceLeaseEnding:               admitAlarm,
	CatalogueDeliveryFailed:         admitAlarm,
	CatalogueRetryExhausted:         admitAlarm,
	MigrationWaveDevicesFailed:      admitAlarm,

	OperationCompleted:               admitRoutine,
	OperationFailed:                  admitRoutine,
	OperationDeadLettered:            admitRoutine,
	EndpointEnrolled:                 admitRoutine,
	EndpointRetired:                  admitRoutine,
	EndpointUnenrolled:               admitRoutine,
	InventoryChanged:                 admitRoutine,
	GroupMemberJoined:                admitRoutine,
	GroupMemberLeft:                  admitRoutine,
	PostureDeviceRecovered:           admitRoutine,
	MDMCommandCompleted:              admitRoutine,
	MDMCommandFailed:                 admitRoutine,
	CatalogueRequestAwaitingApproval: admitRoutine,
	MigrationWaveFinished:            admitRoutine,
}

// deliveryLimits come from notification-limits.v1.json, their only source.
var deliveryLimits = mustDeliveryLimits()

// fleetDeliveryLimitPerMinute is the routine ceiling. It is server-side egress
// policy, rather than a protocol bound: endpoints neither receive nor
// negotiate it.
var fleetDeliveryLimitPerMinute = admissionCeiling(admitRoutine)

// admissionCeiling is the fleet count at which a class is refused for the rest
// of the minute.
func admissionCeiling(class admissionClass) int {
	ceiling := deliveryLimits.FleetDeliveriesPerMinute
	if class >= admitAlarm {
		ceiling += deliveryLimits.AlarmReservePerMinute
	}
	if class >= admitSecurity {
		ceiling += deliveryLimits.SecurityReservePerMinute
	}
	return ceiling
}

// mustDeliveryLimits panics only if the embedded file is invalid, which the
// outbox package's limits test prevents from shipping.
func mustDeliveryLimits() outbox.NotificationLimits {
	limits, err := outbox.NotificationLimitsV1()
	if err != nil {
		panic(err)
	}
	return limits
}
