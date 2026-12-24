package notification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/micromdm/plist"
)

type notificationEmailPresentation struct {
	Template    string
	Subject     string
	StatusLabel string
	Title       string
	Summary     string
	LinkLabel   string
}

var notificationEmailPresentations = map[EventType]notificationEmailPresentation{
	EmergencyAccessUsed: {
		Template: "security-emergency-access-used", Subject: "BrewMDM security: Emergency access used",
		Title: "Emergency access used", StatusLabel: "Emergency access used", LinkLabel: "Review audit log",
	},
	EmergencyAccessDenied: {
		Template: "security-emergency-access-denied", Subject: "BrewMDM security: Emergency access denied",
		Title: "Emergency access denied", StatusLabel: "Emergency access denied", LinkLabel: "Review audit log",
	},
	OperationCompleted: {
		Template: "operation-completed", Subject: "BrewMDM operations: Operation completed", StatusLabel: "Completed",
		Title: "An operation completed", Summary: "A managed operation reached a succeeded terminal state on a device.", LinkLabel: "Review operation",
	},
	EndpointUnenrolled: {
		Template: "endpoint-unenrolled", Subject: "BrewMDM fleet: Device unenrolled", StatusLabel: "Unenrolled",
		Title: "A device unenrolled", Summary: "An MDM enrolment was retired and the device is no longer managed.", LinkLabel: "Review device",
	},
	InventoryChanged: {
		Template: "inventory-changed", Subject: "BrewMDM fleet: Device inventory changed", StatusLabel: "Inventory changed",
		Title: "A device's inventory changed", Summary: "A new inventory observation changed what the control plane records for a device.", LinkLabel: "Review device",
	},
	GroupMemberJoined: {
		Template: "group-member-joined", Subject: "BrewMDM fleet: Device joined a group", StatusLabel: "Joined",
		Title: "A device joined a group", Summary: "A device became a member of a device group.", LinkLabel: "Review device",
	},
	GroupMemberLeft: {
		Template: "group-member-left", Subject: "BrewMDM fleet: Device left a group", StatusLabel: "Left",
		Title: "A device left a group", Summary: "A device stopped being a member of a device group.", LinkLabel: "Review device",
	},
	MDMCommandCompleted: {
		Template: "mdm-command-completed", Subject: "BrewMDM MDM: Command completed", StatusLabel: "Completed",
		Title: "An MDM command completed", Summary: "A device acknowledged an MDM command.", LinkLabel: "Review device enrolment",
	},
	MDMCommandFailed: {
		Template: "mdm-command-failed", Subject: "BrewMDM MDM: Command failed", StatusLabel: "Failed",
		Title: "An MDM command failed", Summary: "A device answered an MDM command with an error.", LinkLabel: "Review device enrolment",
	},
	DeviceWarrantyEnding: {
		Template: "device-warranty-ending", Subject: "BrewMDM fleet: Device warranty ending", StatusLabel: "Warranty ending",
		Title: "A device warranty is ending soon", Summary: "An active device's recorded warranty end date is within the configured notice window.", LinkLabel: "Review device",
	},
	DeviceLeaseEnding: {
		Template: "device-lease-ending", Subject: "BrewMDM fleet: Device lease ending", StatusLabel: "Lease ending",
		Title: "A device lease is ending soon", Summary: "An active device's recorded lease end date is within the configured notice window.", LinkLabel: "Review device",
	},
	SensitiveRevealBurst: {
		Template: "sensitive-reveal-burst", Subject: "BrewMDM security: Sensitive reveal burst", StatusLabel: "Review required",
		Title: "Sensitive reveal burst", Summary: "An actor reached the sensitive reveal burst threshold. No secret values are included in this notification.", LinkLabel: "Review audit log",
	},
	SensitiveValueRead: {
		Template: "sensitive-value-read", Subject: "BrewMDM security: Sensitive value read", StatusLabel: "Metadata read",
		Title: "Endpoint secret metadata was read", Summary: "An authorized session read endpoint secret metadata. No secret value was revealed.", LinkLabel: "Review audit log",
	},
	MDMADEDeviceSyncFailed: {
		Template: "mdm-ade-sync-failed", Subject: "BrewMDM MDM: ADE device sync failed", Title: "ADE device sync failed", StatusLabel: "Failed",
		Summary: "The configured ADE server device sync did not complete. Check token renewal and the retained sync diagnostics.", LinkLabel: "Open maintenance health",
	},
	OperationFailed: {
		Template: "operation-failed", Subject: "BrewMDM operations: Operation failed", StatusLabel: "Action required",
		Title: "An operation failed", Summary: "A managed operation reached a failed terminal state.", LinkLabel: "Review operation",
	},
	EndpointEnrolled: {
		Template: "endpoint-enrolled", Subject: "BrewMDM fleet: Endpoint enrolled", StatusLabel: "Enrolled",
		Title: "An endpoint enrolled", Summary: "A new endpoint completed enrollment and joined the managed fleet.", LinkLabel: "Review endpoint",
	},
	EndpointRetired: {
		Template: "endpoint-retired", Subject: "BrewMDM fleet: Endpoint retired", StatusLabel: "Retired",
		Title: "Endpoint retirement completed", Summary: "One or more endpoints were retired from the managed fleet.", LinkLabel: "Review retired endpoints",
	},
	EndpointAuthenticationAnomaly: {
		Template: "endpoint-authentication-anomaly", Subject: "BrewMDM security: Endpoint authentication anomaly", StatusLabel: "Authentication refused",
		Title: "Endpoint authentication anomaly", Summary: "The control plane observed an unexpected endpoint authentication state.", LinkLabel: "Review endpoint",
	},
	EndpointStoppedReporting: {
		Template: "endpoint-stopped-reporting", Subject: "BrewMDM fleet: Endpoint stopped reporting", StatusLabel: "Reporting stale",
		Title: "An endpoint stopped reporting", Summary: "A managed endpoint passed the stopped-reporting threshold.", LinkLabel: "Review endpoint",
	},
	OperationDeadLettered: {
		Template: "operation-dead-lettered", Subject: "BrewMDM operations: Operation delivery exhausted", StatusLabel: "Delivery exhausted",
		Title: "Operation delivery was exhausted", Summary: "An operation target exhausted its delivery attempts without completing.", LinkLabel: "Review operation",
	},
	AdvisoryProviderFailed: {
		Template: "advisory-provider-failed", Subject: "BrewMDM advisories: Provider refresh failed", StatusLabel: "Provider unavailable",
		Title: "Advisory provider refresh failed", Summary: "An enabled advisory provider did not complete its latest refresh.", LinkLabel: "Review vulnerability posture",
	},
	AdvisoryProviderStale: {
		Template: "advisory-provider-stale", Subject: "BrewMDM advisories: Provider data is stale", StatusLabel: "Data stale",
		Title: "Advisory provider data is stale", Summary: "The latest retained advisory provider data passed the freshness threshold.", LinkLabel: "Review vulnerability posture",
	},
	VulnerabilityCriticalFound: {
		Template: "vulnerability-critical-found", Subject: "BrewMDM vulnerabilities: Critical finding detected", StatusLabel: "Critical finding",
		Title: "Critical vulnerability findings", LinkLabel: "Review vulnerabilities",
		Summary: "Counts are as of this refresh and exclude accepted risks. Each finding counts once per device, package and advisory. Previously open findings can stay open when an assessment is inconclusive.",
	},
	VulnerabilityRemediationOverdue: {
		Template: "vulnerability-remediation-overdue", Subject: "BrewMDM vulnerabilities: Remediation overdue", StatusLabel: "Remediation overdue",
		Title: "Vulnerability findings passed their remediation deadline", Summary: "One or more open findings are still unfixed after the number of days set for their severity in Settings. Nothing was changed on any device.", LinkLabel: "Review patch compliance",
	},
	VulnerabilityRiskExpired: {
		Template: "vulnerability-risk-expired", Subject: "BrewMDM vulnerabilities: Risk acceptance expired", StatusLabel: "Active again",
		Title: "A vulnerability risk acceptance expired", Summary: "At least one finding became active again when its risk acceptance expired.", LinkLabel: "Review vulnerabilities",
	},
	MDMPushTokenDead: {
		Template: "mdm-push-token-dead", Subject: "BrewMDM MDM: Push token is no longer valid", StatusLabel: "Push unavailable",
		Title: "An MDM push token is no longer valid", Summary: "The control plane disabled push delivery for an MDM enrolment after APNs rejected its token.", LinkLabel: "Review MDM enrolment",
	},
	MDMEnrolmentInactive: {
		Template: "mdm-enrolment-inactive", Subject: "BrewMDM MDM: Enrolment is inactive", StatusLabel: "Enrolment inactive",
		Title: "An MDM enrolment remains inactive", Summary: "An MDM enrolment has not restored its push token within the configured inactivity window.", LinkLabel: "Review MDM enrolment",
	},
	MDMPushRoutingFailure: {
		Template: "mdm-push-routing-failure", Subject: "BrewMDM MDM: Push routing failed", StatusLabel: "Routing failure",
		Title: "MDM push routing failed", Summary: "The control plane refused or received a routing failure for an MDM push.", LinkLabel: "Review MDM enrolment",
	},
	MDMDeviceCertificateExpiry: {
		Template: "mdm-device-certificate-expiry", Subject: "BrewMDM MDM: Certificate expiry", StatusLabel: "Certificate attention required",
		Title: "A certificate needs attention", Summary: "A device certificate, or a certificate of the CA that signs device identities, has reached its warning window or has expired.", LinkLabel: "Review certificates",
	},
	MDMEnrolmentIssuerUnavailable: {
		Template: "mdm-enrolment-issuer-unavailable", Subject: "BrewMDM MDM: Enrolment CA is not issuing", StatusLabel: "New enrolments failing",
		Title: "Your enrolment CA has stopped issuing", Summary: "The external certificate authority failed several requests in a row. New devices cannot enrol until it answers again or an Owner switches back to the built-in CA.", LinkLabel: "Review enrolment identity issuer",
	},
	MDMEnrolmentIssuerRevocationDue: {
		Template: "mdm-enrolment-issuer-revocation-due", Subject: "BrewMDM MDM: Revoke a certificate at your CA", StatusLabel: "Revocation needed",
		Title: "A certificate needs revoking at your CA", Summary: "The external certificate authority issued an enrolment certificate that BrewMDM did not accept. No device received it. BrewMDM cannot revoke it, so revoke it at your CA.", LinkLabel: "Review certificates to revoke",
	},
	MDMCredentialExpiring: {
		Template: "mdm-credential-expiring", Subject: "BrewMDM MDM: Credential needs attention", StatusLabel: "Credential attention required",
		Title: "An MDM credential needs attention", Summary: "An instance MDM credential is within its renewal window, has expired or was rejected.", LinkLabel: "Review MDM credentials",
	},
	MDMBootstrapTokenMissing: {
		Template: "mdm-bootstrap-token-missing", Subject: "BrewMDM MDM: Bootstrap token missing", StatusLabel: "Escrow attention required",
		Title: "An MDM bootstrap token is missing", Summary: "A supported enrolled Mac remained without bootstrap-token escrow after the configured window.", LinkLabel: "Review MDM enrolment",
	},
	MDMActivationLockBypassMissed: {
		Template: "mdm-activation-lock-bypass-code-missed", Subject: "BrewMDM MDM: Activation Lock bypass code not escrowed", StatusLabel: "Escrow attention required",
		Title: "An Activation Lock bypass code was not escrowed", Summary: "A supervised device's bypass-code retrieval window ended without an escrowed Activation Lock bypass code.", LinkLabel: "Review MDM enrolment",
	},
	MDMFileVaultRotationFailed: {
		Template: "mdm-filevault-rotation-failed", Subject: "BrewMDM MDM: FileVault key rotation refused", StatusLabel: "Rotation refused",
		Title: "A device refused a FileVault key rotation", Summary: "A Mac refused its personal recovery key rotation command. Its current key stays escrowed. No recovery key material is included in this notification.", LinkLabel: "Review notification",
	},
	MDMFileVaultRotationAlarm: {
		Template: "mdm-filevault-rotation-alarm", Subject: "BrewMDM MDM: FileVault recovery key rotation needs attention", StatusLabel: "Rotation attention required",
		Title: "A scheduled FileVault recovery key rotation needs attention", Summary: "A Mac's scheduled personal recovery key rotation failed or is overdue. Its current key stays escrowed.", LinkLabel: "Review MDM enrolment",
	},
	PostureDeviceRecovered: {
		Template: "posture-device-recovered", Subject: "BrewMDM posture: Device recovered", StatusLabel: "Recovered",
		Title: "A device's posture recovered", Summary: "A persisted non-compliant posture verdict changed to compliant. Nothing was changed on the device.", LinkLabel: "Review device posture",
	},
	PostureExceptionExpired: {
		Template: "posture-exception-expired", Subject: "BrewMDM posture: Exception grant expired", StatusLabel: "Grant expired",
		Title: "A posture exception grant expired", Summary: "An Owner's time-limited posture exception grant reached its stored expiry. This reports the grant ending, not the device's current compliance.", LinkLabel: "Review posture",
	},
	PostureDeviceNonCompliant: {
		Template: "posture-device-non-compliant", Subject: "BrewMDM posture: Device is non-compliant", StatusLabel: "Non-compliant",
		Title: "A device's posture became non-compliant", Summary: "A device's local posture verdict changed to non-compliant. Nothing was changed on the device.", LinkLabel: "Review device posture",
	},
	CatalogueRequestAwaitingApproval: {
		Template: "catalogue-request-awaiting-approval", Subject: "BrewMDM software catalogue: Request awaiting approval", StatusLabel: "Awaiting approval",
		Title: "A software request awaits approval", Summary: "A device submitted a software request that requires operator approval before delivery.", LinkLabel: "Review requests",
	},
	CatalogueDeliveryFailed: {
		Template: "catalogue-delivery-failed", Subject: "BrewMDM software catalogue: Delivery failed", StatusLabel: "Delivery failed",
		Title: "A software delivery failed", Summary: "A managed software delivery failed on a device.", LinkLabel: "Review software catalogue",
	},
	CatalogueRetryExhausted: {
		Template: "catalogue-retry-exhausted", Subject: "BrewMDM software catalogue: Retries exhausted", StatusLabel: "Retries exhausted",
		Title: "Software delivery retries exhausted", Summary: "A managed software delivery spent its retry budget without verifying installation.", LinkLabel: "Review software catalogue",
	},
	MigrationWaveDevicesFailed: {
		Template: "mdm-migration-wave-devices-failed", Subject: "BrewMDM MDM: Devices failed in a migration wave", StatusLabel: "Failed",
		Title: "Devices failed in a migration wave", Summary: "One or more devices in an open migration wave turned to failed. The wave gives a reason for each one.", LinkLabel: "Review migration wave",
	},
	MigrationWaveFinished: {
		Template: "mdm-migration-wave-finished", Subject: "BrewMDM MDM: Migration wave has no waiting devices", StatusLabel: "None waiting",
		Title: "A migration wave has no waiting devices", Summary: "Every device in a migration wave has moved or failed. The wave stays open until someone closes it.", LinkLabel: "Review migration wave",
	},
}

var posturePolicyLabels = map[string]string{"macos": "macOS", "ios": "iOS and iPadOS"}

type notificationSourceDetails struct {
	// Title and Summary replace the event's own when set.
	Title, Summary string
	Facts          []emailtmpl.Fact
	Link           string
}

func (dispatcher *Dispatcher) notificationMessageData(ctx context.Context, eventType EventType, recordID uuid.UUID) (notificationEmailPresentation, emailtmpl.NotificationEventData, error) {
	return dispatcher.subscriptionMessageData(ctx, eventType, recordID, uuid.Nil)
}

// subscriptionMessageData is notificationMessageData as one subscription reads
// it.
func (dispatcher *Dispatcher) subscriptionMessageData(ctx context.Context, eventType EventType, recordID, subscriptionID uuid.UUID) (notificationEmailPresentation, emailtmpl.NotificationEventData, error) {
	presentation, ok := notificationEmailPresentations[eventType]
	if !ok {
		return notificationEmailPresentation{}, emailtmpl.NotificationEventData{}, ErrUnavailable
	}
	var details notificationSourceDetails
	var err error
	if eventType == MDMDeviceCertificateExpiry {
		// A certificate notification counts what its reader's groups hold.
		details, err = dispatcher.fleetCertificateExpirySourceDetails(ctx, recordID, subscriptionID)
	} else {
		details, err = dispatcher.notificationSourceDetails(ctx, eventType, recordID)
	}
	if err != nil {
		return notificationEmailPresentation{}, emailtmpl.NotificationEventData{}, ErrUnavailable
	}
	if details.Title != "" {
		presentation.Title = details.Title
	}
	if details.Summary != "" {
		presentation.Summary = details.Summary
	}
	var safetyNote string
	if eventType != EmergencyAccessUsed && eventType != EmergencyAccessDenied {
		if eventType != MDMDeviceCertificateExpiry {
			details.Facts = append(details.Facts, emailtmpl.Fact{Label: "Event record", Value: recordID.String()})
		}
		safetyNote = "This notification reports retained control-plane state; it did not change policy or endpoint state."
	}
	return presentation, emailtmpl.NotificationEventData{
		Common: emailtmpl.Common{
			Preheader:    presentation.Summary,
			Eyebrow:      "Notification",
			Title:        presentation.Title,
			PublicOrigin: dispatcher.publicOrigin,
		},
		StatusLabel: presentation.StatusLabel,
		Summary:     presentation.Summary,
		Facts:       details.Facts,
		Link:        details.Link,
		LinkLabel:   presentation.LinkLabel,
		SafetyNote:  safetyNote,
	}, nil
}

func (dispatcher *Dispatcher) notificationSourceDetails(ctx context.Context, eventType EventType, recordID uuid.UUID) (notificationSourceDetails, error) {
	switch eventType {
	case EmergencyAccessUsed, EmergencyAccessDenied:
		// Read only the closed audit event name and timestamp. The console's
		// audit route, not the email, is where an authorised Owner sees details.
		var sourceEvent string
		var occurredAt time.Time
		if err := dispatcher.pool.QueryRow(ctx, `SELECT event_type, occurred_at FROM audit_events WHERE id=$1`, recordID).Scan(&sourceEvent, &occurredAt); err != nil {
			return notificationSourceDetails{}, ErrUnavailable
		}
		if mapped, ok := notificationEventForAudit(sourceEvent, ""); !ok || mapped != eventType {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{
			Facts: []emailtmpl.Fact{{Label: "Occurred", Value: emailtmpl.FormatAbsolute(occurredAt)}},
			Link:  consoleLink(dispatcher.publicOrigin, routeAuditExport),
		}, nil
	case MDMADEDeviceSyncFailed:
		var completed time.Time
		if err := dispatcher.pool.QueryRow(ctx, `SELECT completed_at FROM mdm_ade_scheduled_syncs WHERE id=$1 AND succeeded=false`, recordID).Scan(&completed); err != nil {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Condition", Value: "ADE device sync failed"}, {Label: "Occurred", Value: emailtmpl.FormatAbsolute(completed)}}, Link: consoleLink(dispatcher.publicOrigin, routeGovernance)}, nil
	case SensitiveRevealBurst, SensitiveValueRead, OperationFailed, EndpointEnrolled, EndpointRetired, EndpointAuthenticationAnomaly, EndpointStoppedReporting, OperationDeadLettered:
		return dispatcher.auditNotificationSourceDetails(ctx, eventType, recordID)
	case AdvisoryProviderFailed, AdvisoryProviderStale, VulnerabilityCriticalFound:
		return dispatcher.advisoryNotificationSourceDetails(ctx, eventType, recordID)
	case VulnerabilityRemediationOverdue:
		return dispatcher.remediationOverdueSourceDetails(ctx, recordID)
	case VulnerabilityRiskExpired:
		var advisoryID string
		var expiresAt time.Time
		if err := dispatcher.pool.QueryRow(ctx, `SELECT advisory_id, expires_at FROM advisory_risk_acceptances
			WHERE id=$1 AND expiry_notified`, recordID).Scan(&advisoryID, &expiresAt); err != nil {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Advisory", Value: advisoryID}, {Label: "Expired", Value: emailtmpl.FormatAbsolute(expiresAt)}},
			Link: consoleLink(dispatcher.publicOrigin, routeVulnerabilities)}, nil
	case OperationCompleted, EndpointUnenrolled, InventoryChanged, GroupMemberJoined, GroupMemberLeft, MDMCommandCompleted, MDMCommandFailed, DeviceWarrantyEnding, DeviceLeaseEnding:
		return dispatcher.recordNotificationSourceDetails(ctx, recordID)
	case MDMEnrolmentIssuerUnavailable:
		return dispatcher.enrolmentIssuerUnavailableSourceDetails(ctx, recordID)
	case MDMEnrolmentIssuerRevocationDue:
		return dispatcher.enrolmentIssuerRevocationDueSourceDetails(ctx, recordID)
	case MDMDeviceCertificateExpiry:
		return dispatcher.fleetCertificateExpirySourceDetails(ctx, recordID, uuid.Nil)
	case MDMCredentialExpiring:
		// Every alarm but push is a credential-alarm claim; push certificate
		// alarms and rejections remain audit facts.
		details, found, err := dispatcher.credentialAlarmSourceDetails(ctx, recordID)
		if err != nil || found {
			return details, err
		}
		return dispatcher.mdmPushNotificationSourceDetails(ctx, eventType, recordID)
	case MDMPushTokenDead, MDMEnrolmentInactive, MDMPushRoutingFailure, MDMBootstrapTokenMissing, MDMActivationLockBypassMissed, MDMFileVaultRotationAlarm, MDMFileVaultRotationFailed, PostureDeviceNonCompliant, PostureDeviceRecovered, PostureExceptionExpired:
		return dispatcher.mdmPushNotificationSourceDetails(ctx, eventType, recordID)
	case CatalogueRequestAwaitingApproval:
		return dispatcher.catalogueRequestAwaitingApprovalSourceDetails(ctx, recordID)
	case CatalogueDeliveryFailed:
		return dispatcher.catalogueDeliveryFailedSourceDetails(ctx, recordID)
	case CatalogueRetryExhausted:
		return dispatcher.catalogueRetryExhaustedSourceDetails(ctx, recordID)
	case MigrationWaveDevicesFailed, MigrationWaveFinished:
		return dispatcher.migrationWaveSourceDetails(ctx, eventType, recordID)
	default:
		return notificationSourceDetails{}, ErrUnavailable
	}
}

// recordNotificationSourceDetails describes an automation event from its event
// record: what it is about, when, and a console link to the subject.
func (dispatcher *Dispatcher) recordNotificationSourceDetails(ctx context.Context, recordID uuid.UUID) (notificationSourceDetails, error) {
	record, err := loadEventRecord(ctx, dispatcher.pool, recordID)
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	facts := []emailtmpl.Fact{}
	link := recordConsoleLink(dispatcher.publicOrigin, record.ID)
	// An MDM command's subject is the command, which has no console page of
	// its own; the link is the enrolment the command ran on.
	mdmCommand := record.EventType == MDMCommandCompleted || record.EventType == MDMCommandFailed
	for _, ref := range []*Ref{record.Subject, record.Related} {
		if ref == nil {
			continue
		}
		label := refLabel(ref.Kind)
		if mdmCommand && ref.Kind == SubjectOperation {
			label = "MDM command"
		}
		facts = append(facts, emailtmpl.Fact{Label: label, Value: ref.ID})
		switch ref.Kind {
		case SubjectOperation:
			if !mdmCommand {
				link = consoleLink(dispatcher.publicOrigin, routeOperationDetail, ref.ID)
			}
		case SubjectEnrolment:
			if mdmCommand {
				link = consoleLink(dispatcher.publicOrigin, routeMDMEnrolmentDetail, ref.ID)
			}
		case SubjectDevice:
			if record.Subject == ref {
				link = consoleLink(dispatcher.publicOrigin, routeDeviceDetail, ref.ID)
			}
		}
	}
	facts = append(facts, emailtmpl.Fact{Label: "Occurred", Value: emailtmpl.FormatAbsolute(record.OccurredAt)})
	return notificationSourceDetails{Facts: facts, Link: link}, nil
}

func refLabel(kind string) string {
	switch kind {
	case SubjectDevice:
		return "Device"
	case SubjectEnrolment:
		return "Enrolment"
	case SubjectOperation:
		return "Operation"
	default:
		return "Group"
	}
}

func (dispatcher *Dispatcher) auditNotificationSourceDetails(ctx context.Context, eventType EventType, recordID uuid.UUID) (notificationSourceDetails, error) {
	var sourceEvent, subjectID string
	var dataBytes []byte
	var occurredAt time.Time
	err := dispatcher.pool.QueryRow(ctx, `SELECT event_type,COALESCE(subject_id::text,''),data,occurred_at FROM audit_events WHERE id=$1`, recordID).Scan(&sourceEvent, &subjectID, &dataBytes, &occurredAt)
	if err != nil {
		return notificationSourceDetails{}, err
	}
	var data map[string]any
	decoder := json.NewDecoder(bytes.NewReader(dataBytes))
	decoder.UseNumber()
	if err := decoder.Decode(&data); err != nil {
		return notificationSourceDetails{}, err
	}
	mapped, ok := notificationEventForAudit(sourceEvent, stringField(data, "targetState"))
	if !ok || mapped != eventType {
		return notificationSourceDetails{}, ErrUnavailable
	}
	occurred := emailtmpl.FormatAbsolute(occurredAt)
	switch eventType {
	case SensitiveRevealBurst, SensitiveValueRead:
		// Never resolve a secret name or environment name for notifications.
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Occurred", Value: occurred}}, Link: consoleLink(dispatcher.publicOrigin, routeAuditExport)}, nil
	case OperationFailed:
		operationID := stringField(data, "operationId")
		if !canonicalUUID(operationID) || !canonicalUUID(subjectID) {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Operation", Value: operationID}, {Label: "Endpoint", Value: subjectID}, {Label: "Disposition", Value: stringField(data, "terminalDisposition")}, {Label: "Occurred", Value: occurred}}, Link: consoleLink(dispatcher.publicOrigin, routeOperationDetail, operationID)}, nil
	case OperationDeadLettered:
		operationID, attemptID := stringField(data, "operationId"), stringField(data, "deliveryAttemptId")
		if !canonicalUUID(operationID) || !canonicalUUID(subjectID) || !canonicalUUID(attemptID) {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Operation", Value: operationID}, {Label: "Endpoint", Value: subjectID}, {Label: "Delivery attempt", Value: attemptID}, {Label: "Occurred", Value: occurred}}, Link: consoleLink(dispatcher.publicOrigin, routeOperationDetail, operationID)}, nil
	case EndpointRetired:
		retiredCount := integerField(data, "retiredCount")
		if retiredCount < 1 {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Endpoints retired", Value: strconv.FormatInt(retiredCount, 10)}, {Label: "Occurred", Value: occurred}}, Link: consoleLink(dispatcher.publicOrigin, routeDevices) + "?retired=true"}, nil
	case EndpointAuthenticationAnomaly:
		if !canonicalUUID(subjectID) || stringField(data, "anomalyClass") == "" || stringField(data, "disposition") == "" {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Endpoint", Value: subjectID}, {Label: "Anomaly", Value: stringField(data, "anomalyClass")}, {Label: "Disposition", Value: stringField(data, "disposition")}, {Label: "Occurred", Value: occurred}}, Link: consoleLink(dispatcher.publicOrigin, routeDeviceDetail, subjectID)}, nil
	case EndpointEnrolled, EndpointStoppedReporting:
		if !canonicalUUID(subjectID) {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "Endpoint", Value: subjectID}, {Label: "Occurred", Value: occurred}}, Link: consoleLink(dispatcher.publicOrigin, routeDeviceDetail, subjectID)}, nil
	default:
		return notificationSourceDetails{}, ErrUnavailable
	}
}

func (dispatcher *Dispatcher) advisoryNotificationSourceDetails(ctx context.Context, eventType EventType, recordID uuid.UUID) (notificationSourceDetails, error) {
	var sourceEvent, provider, providerState string
	var providerAsOf, completedAt time.Time
	var newCount, previouslyOpen *int64
	err := dispatcher.pool.QueryRow(ctx, `SELECT event.event_type,COALESCE(event.provider,refresh.provider),refresh.provider_state,
		refresh.provider_as_of,refresh.completed_at,event.new_critical_count,event.previously_open_critical_count
		FROM advisory_notification_events event JOIN advisory_refreshes refresh ON refresh.id=event.refresh_id WHERE event.id=$1`, recordID).Scan(&sourceEvent, &provider, &providerState, &providerAsOf, &completedAt, &newCount, &previouslyOpen)
	if err != nil || sourceEvent != string(eventType) {
		return notificationSourceDetails{}, ErrUnavailable
	}
	if eventType == AdvisoryProviderFailed {
		// The refresh keeps the advisory sources' state. This event is one
		// provider's failure, which an available refresh can carry.
		providerState = "unavailable"
	}
	facts := []emailtmpl.Fact{{Label: "Provider", Value: provider}, {Label: "Provider state", Value: providerState}, {Label: "Provider data as of", Value: emailtmpl.FormatAbsolute(providerAsOf)}, {Label: "Refresh completed", Value: emailtmpl.FormatAbsolute(completedAt)}}
	if eventType == VulnerabilityCriticalFound {
		if newCount == nil || previouslyOpen == nil {
			facts = append(facts, emailtmpl.Fact{Label: "Critical finding counts", Value: "Not recorded for this event"})
		} else {
			facts = append(facts,
				emailtmpl.Fact{Label: "New critical findings", Value: strconv.FormatInt(*newCount, 10)},
				emailtmpl.Fact{Label: "Previously open critical findings", Value: strconv.FormatInt(*previouslyOpen, 10)},
				emailtmpl.Fact{Label: "Open critical findings", Value: strconv.FormatInt(*newCount+*previouslyOpen, 10)},
			)
		}
	}
	return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routeVulnerabilities)}, nil
}

func (dispatcher *Dispatcher) mdmPushNotificationSourceDetails(ctx context.Context, eventType EventType, recordID uuid.UUID) (notificationSourceDetails, error) {
	var sourceEvent, subjectID string
	var dataBytes []byte
	var occurredAt time.Time
	if err := dispatcher.pool.QueryRow(ctx, `SELECT event_type,COALESCE(subject_id::text,''),data,occurred_at FROM audit_events WHERE id=$1`, recordID).Scan(&sourceEvent, &subjectID, &dataBytes, &occurredAt); err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	var data map[string]any
	decoder := json.NewDecoder(bytes.NewReader(dataBytes))
	decoder.UseNumber()
	if err := decoder.Decode(&data); err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	mapped, ok := notificationEventForAudit(sourceEvent, stringField(data, "failure"))
	if !ok || mapped != eventType {
		return notificationSourceDetails{}, ErrUnavailable
	}
	occurred := emailtmpl.FormatAbsolute(occurredAt)
	link := consoleLink(dispatcher.publicOrigin, routeNotifications) + "?recordId=" + url.QueryEscape(recordID.String())
	switch eventType {
	case MDMPushTokenDead:
		if !canonicalUUID(subjectID) {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: subjectID}, {Label: "Occurred", Value: occurred}}, Link: link}, nil
	case MDMBootstrapTokenMissing:
		missing, err := time.Parse(time.RFC3339Nano, stringField(data, "missingSince"))
		if !canonicalUUID(subjectID) || err != nil {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: subjectID}, {Label: "Missing since", Value: emailtmpl.FormatAbsolute(missing)}, {Label: "Occurred", Value: occurred}}, Link: link}, nil
	case MDMActivationLockBypassMissed:
		ended, err := time.Parse(time.RFC3339Nano, stringField(data, "windowEndsAt"))
		if !canonicalUUID(subjectID) || err != nil {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: subjectID}, {Label: "Retrieval window ended", Value: emailtmpl.FormatAbsolute(ended)}, {Label: "Occurred", Value: occurred}}, Link: link}, nil
	case MDMFileVaultRotationFailed:
		rotationID := stringField(data, "rotationId")
		if !canonicalUUID(rotationID) || stringField(data, "failure") != "command_failed" {
			return notificationSourceDetails{}, ErrUnavailable
		}
		var device string
		if err := dispatcher.pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_filevault_rotations WHERE id=$1`, rotationID).Scan(&device); err != nil || filevault.AuditSubject(device).String() != subjectID {
			return notificationSourceDetails{}, ErrUnavailable
		}
		// Project only named, non-secret fields. Never serialize the audit map,
		// command result or ErrorChain, or scrub secrets by matching their values.
		facts := []emailtmpl.Fact{{Label: "Device", Value: device}, {Label: "Failure class", Value: "command_failed"}, {Label: "Rotation", Value: rotationID}, {Label: "Occurred", Value: occurred}}
		return notificationSourceDetails{Facts: facts, Link: link}, nil
	case MDMFileVaultRotationAlarm:
		// The subject is the FileVault device subject; the enrolment and the
		// interval come from the closed fact. No key material is ever in it.
		enrolment := stringField(data, "enrolmentId")
		reason := stringField(data, "reason")
		months := integerField(data, "intervalMonths")
		if subjectID == "" || !canonicalUUID(enrolment) || months < 1 || (reason != "missed" && reason != "failed") {
			return notificationSourceDetails{}, ErrUnavailable
		}
		condition := "Scheduled rotation failed"
		if reason == "missed" {
			condition = "Scheduled rotation overdue"
		}
		facts := []emailtmpl.Fact{{Label: "MDM enrolment", Value: enrolment}, {Label: "Condition", Value: condition}, {Label: "Rotation interval", Value: monthsLabel(months)}, {Label: "Occurred", Value: occurred}}
		return notificationSourceDetails{Facts: facts, Link: link}, nil
	case PostureExceptionExpired:
		policy, scope := stringField(data, "policyId"), stringField(data, "scope")
		exception := stringField(data, "exceptionId")
		expires, err := time.Parse(time.RFC3339Nano, stringField(data, "expiresAt"))
		if !canonicalUUID(subjectID) || !canonicalUUID(exception) || posturePolicyLabels[policy] == "" || err != nil || (scope != "device" && scope != "cohort") {
			return notificationSourceDetails{}, ErrUnavailable
		}
		label, link := "MDM enrolment", consoleLink(dispatcher.publicOrigin, routeDevicePostureDetail, subjectID)
		if scope == "cohort" {
			if integerField(data, "groupRevision") < 1 {
				return notificationSourceDetails{}, ErrUnavailable
			}
			label, link = "Device group", consoleLink(dispatcher.publicOrigin, routeDevicePosture)
		}
		facts := []emailtmpl.Fact{{Label: label, Value: subjectID}, {Label: "Exception grant", Value: exception}, {Label: "Posture policy", Value: posturePolicyLabels[policy]}, {Label: "Grant expired", Value: emailtmpl.FormatAbsolute(expires)}, {Label: "Occurred", Value: occurred}}
		if scope == "cohort" {
			facts = append(facts, emailtmpl.Fact{Label: "Group revision", Value: strconv.FormatInt(integerField(data, "groupRevision"), 10)})
		}
		return notificationSourceDetails{Facts: facts, Link: link}, nil
	case PostureDeviceNonCompliant, PostureDeviceRecovered:
		// The fact names only the device and its policy; the link opens the
		// device's posture page, which shows the rules and their evidence.
		policy := stringField(data, "policyId")
		if !canonicalUUID(subjectID) || (policy != "macos" && policy != "ios") {
			return notificationSourceDetails{}, ErrUnavailable
		}
		facts := []emailtmpl.Fact{{Label: "MDM enrolment", Value: subjectID}, {Label: "Posture policy", Value: posturePolicyLabels[policy]}, {Label: "Occurred", Value: occurred}}
		return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routeDevicePostureDetail, subjectID)}, nil
	case MDMEnrolmentInactive:
		started, err := time.Parse(time.RFC3339Nano, stringField(data, "inactivityStartedAt"))
		if !canonicalUUID(subjectID) || err != nil {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: subjectID}, {Label: "Inactivity started", Value: emailtmpl.FormatAbsolute(started)}, {Label: "Occurred", Value: occurred}}, Link: link}, nil
	case MDMPushRoutingFailure:
		topic := stringField(data, "topic")
		if !canonicalUUID(subjectID) || topic == "" || integerField(data, "tokenUpdateTally") < 1 {
			return notificationSourceDetails{}, ErrUnavailable
		}
		return notificationSourceDetails{Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: subjectID}, {Label: "Topic", Value: topic}, {Label: "Occurred", Value: occurred}}, Link: link}, nil
	case MDMCredentialExpiring:
		expires, err := time.Parse(time.RFC3339Nano, stringField(data, "expiresAt"))
		cause := stringField(data, "cause")
		if subjectID != "" || err != nil || (cause != "renewal-window" && cause != "provider-rejected") {
			return notificationSourceDetails{}, ErrUnavailable
		}
		condition := "Renewal window reached"
		if cause == "provider-rejected" {
			condition = "APNs rejected the certificate"
		}
		var window string
		if cause == "renewal-window" {
			// The recorder appends this fact with its claim's own instant, so
			// the stored window is read back rather than recomputed. A fact
			// recorded before window claims existed has none and omits it.
			err := dispatcher.pool.QueryRow(ctx, `SELECT alarm_window FROM mdm_credential_expiry_alarms WHERE credential_kind='push-certificate' AND expires_at=$1 AND recorded_at=$2`, expires, occurredAt).Scan(&window)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return notificationSourceDetails{}, ErrUnavailable
			}
			if window == "expired" {
				condition = "Expired"
			}
		}
		facts := []emailtmpl.Fact{{Label: "Credential", Value: "Push certificate"}, {Label: "Certificate expires", Value: emailtmpl.FormatAbsolute(expires)}, {Label: "Certificate condition", Value: condition}}
		if label, ok := credentialAlarmWindowLabels[window]; ok {
			facts = append(facts, emailtmpl.Fact{Label: "Alarm window", Value: label})
		}
		var summary string
		if cause == "renewal-window" {
			summary = "The MDM push certificate needs renewal."
			if window == "expired" {
				summary = "The MDM push certificate has expired."
			}
			facts = append(facts, emailtmpl.Fact{Label: "Next step", Value: "Renew the existing push certificate with the same Apple Account and upload it in Settings > Setup."})
		}
		facts = append(facts, emailtmpl.Fact{Label: "Occurred", Value: occurred})
		return notificationSourceDetails{Summary: summary, Facts: facts, Link: link}, nil
	default:
		return notificationSourceDetails{}, ErrUnavailable
	}
}

var credentialAlarmWindowLabels = map[string]string{
	"60d":     "60 days before expiry",
	"30d":     "30 days before expiry",
	"14d":     "14 days before expiry",
	"7d":      "7 days before expiry",
	"expired": "Expired",
}

// credentialAlarmClaimLabels names each lifecycle that notifies through its
// own alarm claim. Push certificate claims are absent: push notifies through
// its audit fact.
var credentialAlarmClaimLabels = map[string]struct{ credential, expiry string }{
	"ade-token":            {credential: "Automated Device Enrollment server token", expiry: "Token expires"},
	"tls-chain":            {credential: "TLS certificate chain", expiry: "Chain expires"},
	"apple-business-api":   {credential: "Apple Business API key", expiry: "Key expires"},
	"apps-and-books-token": {credential: "Apps and Books token", expiry: "Token expires"}, // #nosec G101 -- labels, not a credential.
}

// credentialAlarmSourceDetails renders an ADE token, TLS chain, Apple
// Business API key or Apps and Books token expiry claim. The claim holds only the expiry instant and schedule window, so
// nothing here can carry token material, server identity, the account hint or
// certificate names.
func (dispatcher *Dispatcher) credentialAlarmSourceDetails(ctx context.Context, recordID uuid.UUID) (notificationSourceDetails, bool, error) {
	var kind, window string
	var expiresAt, recordedAt time.Time
	err := dispatcher.pool.QueryRow(ctx, `SELECT credential_kind,alarm_window,expires_at,recorded_at FROM mdm_credential_expiry_alarms WHERE id=$1 AND credential_kind IN ('ade-token','tls-chain','apple-business-api','apps-and-books-token')`, recordID).Scan(&kind, &window, &expiresAt, &recordedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return notificationSourceDetails{}, false, nil
	}
	if err != nil {
		return notificationSourceDetails{}, true, ErrUnavailable
	}
	label, ok := credentialAlarmWindowLabels[window]
	names, known := credentialAlarmClaimLabels[kind]
	if !ok || !known {
		return notificationSourceDetails{}, true, ErrUnavailable
	}
	link := consoleLink(dispatcher.publicOrigin, routeNotifications) + "?recordId=" + url.QueryEscape(recordID.String())
	return notificationSourceDetails{Facts: []emailtmpl.Fact{
		{Label: "Credential", Value: names.credential},
		{Label: names.expiry, Value: emailtmpl.FormatAbsolute(expiresAt)},
		{Label: "Alarm window", Value: label},
		{Label: "Occurred", Value: emailtmpl.FormatAbsolute(recordedAt)},
	}, Link: link}, true, nil
}

func stringField(data map[string]any, key string) string {
	value, _ := data[key].(string)
	return value
}

// monthsLabel is "1 month", "6 months".
func monthsLabel(months int64) string {
	if months == 1 {
		return "1 month"
	}
	return strconv.FormatInt(months, 10) + " months"
}

func integerField(data map[string]any, key string) int64 {
	value, ok := data[key].(json.Number)
	if !ok {
		return 0
	}
	parsed, err := value.Int64()
	if err != nil || parsed < 0 {
		return 0
	}
	return parsed
}

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }

func (dispatcher *Dispatcher) catalogueRequestAwaitingApprovalSourceDetails(ctx context.Context, recordID uuid.UUID) (notificationSourceDetails, error) {
	var displayName, bundleID, targetVersion, deviceID, enrolmentID string
	var requestedAt time.Time
	err := dispatcher.pool.QueryRow(ctx, `SELECT i.display_name,i.target_bundle_identifier,r.target_version,r.device_id::text,r.enrolment_id::text,r.requested_at
		FROM mdm_self_service_requests r
		JOIN mdm_package_catalogue_items i ON i.id=r.item_id
		WHERE r.id=$1 AND r.approval='required'`, recordID).Scan(&displayName, &bundleID, &targetVersion, &deviceID, &enrolmentID, &requestedAt)
	if err == nil {
		facts := []emailtmpl.Fact{
			{Label: "Item", Value: formatCatalogueItem(displayName, bundleID, targetVersion)},
			{Label: "Device", Value: deviceID},
			{Label: "Enrolment", Value: enrolmentID},
			{Label: "Reason", Value: "Self-service software request requires operator approval."},
			{Label: "Requested", Value: emailtmpl.FormatAbsolute(requestedAt)},
		}
		return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routePackageCatalogue)}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return notificationSourceDetails{}, ErrUnavailable
	}
	var packageKind, packageIdentity string
	var createdAt time.Time
	err = dispatcher.pool.QueryRow(ctx, `SELECT package_kind,package_identity,creator_device_id::text,created_at
		FROM catalogue_requests
		WHERE id=$1 AND creator_kind='device-self-service' AND creator_device_id IS NOT NULL`, recordID).Scan(&packageKind, &packageIdentity, &deviceID, &createdAt)
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	facts := []emailtmpl.Fact{
		{Label: "Item", Value: packageKind + " " + packageIdentity},
		{Label: "Device", Value: deviceID},
		{Label: "Reason", Value: "Homebrew catalogue request requires operator approval."},
		{Label: "Requested", Value: emailtmpl.FormatAbsolute(createdAt)},
	}
	return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routeRequests)}, nil
}

func (dispatcher *Dispatcher) catalogueDeliveryFailedSourceDetails(ctx context.Context, recordID uuid.UUID) (notificationSourceDetails, error) {
	var displayName, bundleID, targetVersion, deviceID, enrolmentID, reason string
	var deliveryID uuid.UUID
	var observedAt time.Time
	err := dispatcher.pool.QueryRow(ctx, `SELECT i.display_name,i.target_bundle_identifier,r.target_version,r.device_id::text,r.enrolment_id::text,f.delivery_id,o.reason,o.observed_at
		FROM mdm_self_service_failure_outcomes o
		JOIN mdm_self_service_requests r ON r.id=o.request_id
		JOIN mdm_self_service_fulfilments f ON f.request_id=r.id
		JOIN mdm_package_catalogue_items i ON i.id=r.item_id
		WHERE f.delivery_id=$1`, recordID).Scan(&displayName, &bundleID, &targetVersion, &deviceID, &enrolmentID, &deliveryID, &reason, &observedAt)
	if err == nil {
		reasonText := dispatcher.selfServiceFailureReason(ctx, deliveryID, reason)
		facts := []emailtmpl.Fact{
			{Label: "Item", Value: formatCatalogueItem(displayName, bundleID, targetVersion)},
			{Label: "Device", Value: deviceID},
			{Label: "Enrolment", Value: enrolmentID},
			{Label: "Reason", Value: reasonText},
			{Label: "Delivery", Value: deliveryID.String()},
			{Label: "Occurred", Value: emailtmpl.FormatAbsolute(observedAt)},
		}
		return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routePackageCatalogue)}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return notificationSourceDetails{}, ErrUnavailable
	}
	var verificationState string
	var verifiedAt, parkedAt, queueUpdatedAt, resultReceivedAt *time.Time
	var queueState, parkReason, resultStatus *string
	var rawPayload []byte
	var queuedAt time.Time
	err = dispatcher.pool.QueryRow(ctx, `SELECT i.display_name,i.target_bundle_identifier,r.target_version,a.enrolment_id::text,
		COALESCE((SELECT c.agent_device_id::text FROM mdm_enrolments e
			JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status='verified'
			WHERE e.id=a.enrolment_id
			  AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high'))
			LIMIT 1),''),
		d.verification_state,d.verified_at,q.state,q.park_reason,q.parked_at,q.updated_at,res.status,res.raw_payload,res.received_at,a.queued_at
		FROM mdm_package_catalogue_delivery_attempts a
		JOIN mdm_package_catalogue_items i ON i.id=a.item_id
		JOIN mdm_package_catalogue_revisions r ON r.id=a.revision_id
		JOIN mdm_enterprise_application_deliveries d ON d.id=a.delivery_id
		LEFT JOIN mdm_commands cmd ON cmd.command_uuid=d.command_uuid
		LEFT JOIN mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=d.enrolment_id
		LEFT JOIN mdm_command_results res ON res.queue_id=q.id AND res.command_id=q.command_id AND res.enrolment_id=q.enrolment_id
		WHERE a.delivery_id=$1
		LIMIT 1`, recordID).Scan(&displayName, &bundleID, &targetVersion, &enrolmentID, &deviceID, &verificationState, &verifiedAt, &queueState, &parkReason, &parkedAt, &queueUpdatedAt, &resultStatus, &rawPayload, &resultReceivedAt, &queuedAt)
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	reasonText, occurredAt := catalogueAttemptFailureReason(verificationState, verifiedAt, queueState, parkReason, parkedAt, queueUpdatedAt, resultStatus, rawPayload, resultReceivedAt, queuedAt)
	if reasonText == "" {
		return notificationSourceDetails{}, ErrUnavailable
	}
	facts := []emailtmpl.Fact{{Label: "Item", Value: formatCatalogueItem(displayName, bundleID, targetVersion)}}
	if deviceID != "" {
		facts = append(facts, emailtmpl.Fact{Label: "Device", Value: deviceID}, emailtmpl.Fact{Label: "Enrolment", Value: enrolmentID})
	} else {
		facts = append(facts, emailtmpl.Fact{Label: "Device", Value: enrolmentID})
	}
	facts = append(facts,
		emailtmpl.Fact{Label: "Reason", Value: reasonText},
		emailtmpl.Fact{Label: "Delivery", Value: recordID.String()},
		emailtmpl.Fact{Label: "Occurred", Value: emailtmpl.FormatAbsolute(occurredAt)},
	)
	return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routePackageCatalogue)}, nil
}

func (dispatcher *Dispatcher) catalogueRetryExhaustedSourceDetails(ctx context.Context, recordID uuid.UUID) (notificationSourceDetails, error) {
	var displayName, bundleID, targetVersion, enrolmentID, deviceID, verificationState string
	var attempt int
	var deliveryID uuid.UUID
	var verifiedAt, parkedAt, queueUpdatedAt, resultReceivedAt *time.Time
	var queueState, parkReason, resultStatus *string
	var rawPayload []byte
	var queuedAt time.Time
	err := dispatcher.pool.QueryRow(ctx, `SELECT i.display_name,i.target_bundle_identifier,r.target_version,a.enrolment_id::text,
		COALESCE((SELECT c.agent_device_id::text FROM mdm_enrolments e
			JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status='verified'
			WHERE e.id=a.enrolment_id
			  AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high'))
			LIMIT 1),''),
		a.attempt,a.delivery_id,d.verification_state,d.verified_at,q.state,q.park_reason,q.parked_at,q.updated_at,res.status,res.raw_payload,res.received_at,a.queued_at
		FROM mdm_package_catalogue_delivery_attempts a
		JOIN mdm_package_catalogue_items i ON i.id=a.item_id
		JOIN mdm_package_catalogue_revisions r ON r.id=a.revision_id
		JOIN mdm_enterprise_application_deliveries d ON d.id=a.delivery_id
		LEFT JOIN mdm_commands cmd ON cmd.command_uuid=d.command_uuid
		LEFT JOIN mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=d.enrolment_id
		LEFT JOIN mdm_command_results res ON res.queue_id=q.id AND res.command_id=q.command_id AND res.enrolment_id=q.enrolment_id
		WHERE a.id=$1`, recordID).Scan(&displayName, &bundleID, &targetVersion, &enrolmentID, &deviceID, &attempt, &deliveryID, &verificationState, &verifiedAt, &queueState, &parkReason, &parkedAt, &queueUpdatedAt, &resultStatus, &rawPayload, &resultReceivedAt, &queuedAt)
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	baseReason, occurredAt := catalogueAttemptFailureReason(verificationState, verifiedAt, queueState, parkReason, parkedAt, queueUpdatedAt, resultStatus, rawPayload, resultReceivedAt, queuedAt)
	reasonText := "Retry budget spent after " + strconv.Itoa(attempt) + " attempts without verifying installation."
	if baseReason != "" {
		reasonText = "Retry budget spent after " + strconv.Itoa(attempt) + " attempts: " + baseReason
	}
	facts := []emailtmpl.Fact{{Label: "Item", Value: formatCatalogueItem(displayName, bundleID, targetVersion)}}
	if deviceID != "" {
		facts = append(facts, emailtmpl.Fact{Label: "Device", Value: deviceID}, emailtmpl.Fact{Label: "Enrolment", Value: enrolmentID})
	} else {
		facts = append(facts, emailtmpl.Fact{Label: "Device", Value: enrolmentID})
	}
	facts = append(facts,
		emailtmpl.Fact{Label: "Reason", Value: reasonText},
		emailtmpl.Fact{Label: "Attempts", Value: strconv.Itoa(attempt)},
		emailtmpl.Fact{Label: "Delivery", Value: deliveryID.String()},
		emailtmpl.Fact{Label: "Occurred", Value: emailtmpl.FormatAbsolute(occurredAt)},
	)
	return notificationSourceDetails{Facts: facts, Link: consoleLink(dispatcher.publicOrigin, routePackageCatalogue)}, nil
}

func formatCatalogueItem(displayName, bundleID, targetVersion string) string {
	return displayName + " (" + bundleID + " " + targetVersion + ")"
}

func (dispatcher *Dispatcher) selfServiceFailureReason(ctx context.Context, deliveryID uuid.UUID, reason string) string {
	switch reason {
	case "install-refused":
		var status string
		var raw []byte
		err := dispatcher.pool.QueryRow(ctx, `SELECT r.status,r.raw_payload FROM mdm_enterprise_application_deliveries d
			JOIN mdm_commands c ON c.command_uuid=d.command_uuid
			JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
			JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
			WHERE d.id=$1 AND r.status IN ('Error','CommandFormatError')`, deliveryID).Scan(&status, &raw)
		if err == nil {
			return safeCommandFailureReason(status, raw)
		}
		return "The device refused the installation command."
	case "delivery-lost":
		return "The installation command was lost or parked before completion."
	case "not-verified":
		return "Inventory did not verify the expected app and version after acknowledgement."
	case "re-enrolled":
		return "The device re-enrolled before installation completed."
	default:
		return "Software delivery failed."
	}
}

func catalogueAttemptFailureReason(verificationState string, verifiedAt *time.Time, queueState, parkReason *string, parkedAt, queueUpdatedAt *time.Time, resultStatus *string, rawPayload []byte, resultReceivedAt *time.Time, queuedAt time.Time) (string, time.Time) {
	occurredAt := queuedAt
	if resultReceivedAt != nil && resultReceivedAt.After(occurredAt) {
		occurredAt = *resultReceivedAt
	}
	if parkedAt != nil && parkedAt.After(occurredAt) {
		occurredAt = *parkedAt
	}
	if verifiedAt != nil && verifiedAt.After(occurredAt) {
		occurredAt = *verifiedAt
	}
	if queueUpdatedAt != nil && queueUpdatedAt.After(occurredAt) {
		occurredAt = *queueUpdatedAt
	}
	if resultStatus != nil && (*resultStatus == "Error" || *resultStatus == "CommandFormatError") {
		return safeCommandFailureReason(*resultStatus, rawPayload), occurredAt
	}
	if queueState != nil {
		switch *queueState {
		case "failed":
			return "The device refused the installation command.", occurredAt
		case "parked":
			if parkReason != nil {
				switch *parkReason {
				case "expired":
					return "The installation command expired before the device completed it.", occurredAt
				case "lost_mode":
					return "The device is in Lost Mode.", occurredAt
				case "secret_unavailable":
					return "The installation command could not be delivered because its signing or download material was unavailable.", occurredAt
				}
			}
			return "The queue stopped trying to deliver this command.", occurredAt
		case "cancelled":
			return "The installation command was cancelled.", occurredAt
		}
	}
	if verificationState == "not-installed" {
		return "Inventory did not verify the expected app and version after acknowledgement.", occurredAt
	}
	if queueState == nil {
		return "The command is no longer in the queue.", occurredAt
	}
	return "", occurredAt
}

// safeCommandFailureReason projects only numeric ErrorCode and closed status
// classes; raw device ErrorChain strings never enter operator notifications.
func safeCommandFailureReason(status string, raw []byte) string {
	reason := "The device rejected the command. No safe error detail was reported."
	if status == "CommandFormatError" {
		reason = "The device rejected the command format."
	}
	if len(raw) == 0 || len(raw) > 256*1024 {
		return reason
	}
	var parsed map[string]any
	if err := plist.Unmarshal(raw, &parsed); err != nil {
		return reason
	}
	chain, _ := parsed["ErrorChain"].([]any)
	for _, item := range chain {
		entry, _ := item.(map[string]any)
		var number string
		switch value := entry["ErrorCode"].(type) {
		case int64:
			number = strconv.FormatInt(value, 10)
		case uint64:
			number = strconv.FormatUint(value, 10)
		default:
			continue
		}
		if entry["ErrorDomain"] == "MCMDMErrorDomain" && number == "12078" {
			reason = "The device is in Lost Mode."
		}
		return reason + " Device error code " + number + "."
	}
	return reason
}
