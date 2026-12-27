package notification

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

// AuditBridgeDispatcher preserves the existing audit wakeup delivery, then
// turns its closed audit facts into notification events.
// The audit event UUID is the stable source identity for fanout coalescing.
type AuditBridgeDispatcher struct {
	pool    *pgxpool.Pool
	wakeup  outbox.Dispatcher
	service *Service
}

func NewAuditBridgeDispatcher(pool *pgxpool.Pool, wakeup outbox.Dispatcher, service *Service) (*AuditBridgeDispatcher, error) {
	if pool == nil || wakeup == nil || service == nil {
		return nil, ErrUnavailable
	}
	return &AuditBridgeDispatcher{pool: pool, wakeup: wakeup, service: service}, nil
}

func (bridge *AuditBridgeDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	if bridge == nil || bridge.pool == nil || bridge.wakeup == nil || bridge.service == nil || ctx == nil || delivery.Topic != outbox.TopicAuditEventRecorded {
		return ErrInvalid
	}
	if err := bridge.wakeup.Dispatch(ctx, delivery); err != nil {
		return err
	}
	auditID, err := canonicalid.Read(delivery.AuditEventID)
	if err != nil {
		return ErrInvalid
	}
	var eventType, targetState string
	var subjectID *uuid.UUID
	var operationID, targetEnrolmentID, dataEnrolmentID, scope, rotationID *string
	var occurredAt time.Time
	err = bridge.pool.QueryRow(ctx, `SELECT event_type, COALESCE(data->>'targetState',data->>'failure',data->>'projectionOutcome',''), subject_id, data->>'operationId', data->>'targetEnrolmentId', data->>'enrolmentId', data->>'scope', data->>'rotationId', occurred_at FROM audit_events WHERE id=$1`, auditID).Scan(&eventType, &targetState, &subjectID, &operationID, &targetEnrolmentID, &dataEnrolmentID, &scope, &rotationID, &occurredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	notificationEvent, ok := notificationEventForAudit(eventType, targetState)
	if !ok {
		return nil
	}
	subject, related := bridge.auditSubjects(ctx, notificationEvent, subjectID, operationID, targetEnrolmentID, dataEnrolmentID, scope, rotationID)
	return bridge.service.PublishSubjectAt(ctx, notificationEvent, auditID.String(), subject, related, occurredAt)
}

// auditSubjects names what a bridged audit event is about. An operation event
// is about the operation and relates to the device it ran on; a device,
// enrolment or group event is about that device, enrolment or group. An event
// whose audit row names no such subject carries none.
func (bridge *AuditBridgeDispatcher) auditSubjects(ctx context.Context, event EventType, subjectID *uuid.UUID, operationID, targetEnrolmentID, dataEnrolmentID, scope, rotationID *string) (subject, related *Ref) {
	var audited *uuid.UUID
	if subjectID != nil && *subjectID != uuid.Nil {
		audited = subjectID
	}
	switch event {
	case OperationFailed, OperationCompleted, OperationDeadLettered:
		if operationID == nil || audited == nil {
			return nil, nil
		}
		if _, err := canonicalid.Read(*operationID); err != nil {
			return nil, nil
		}
		return &Ref{Kind: SubjectOperation, ID: *operationID}, &Ref{Kind: SubjectDevice, ID: audited.String()}
	case EndpointEnrolled, EndpointRetired, EndpointAuthenticationAnomaly, EndpointStoppedReporting, InventoryChanged:
		if audited != nil {
			return &Ref{Kind: SubjectDevice, ID: audited.String()}, nil
		}
	case EndpointUnenrolled:
		// The retirement audit row's subject is its receipt, so the enrolment
		// that was retired is named in the row's data.
		if targetEnrolmentID == nil {
			return nil, nil
		}
		if _, err := canonicalid.Read(*targetEnrolmentID); err != nil {
			return nil, nil
		}
		return &Ref{Kind: SubjectEnrolment, ID: *targetEnrolmentID}, nil
	case MDMEnrolmentInactive, MDMPushTokenDead, MDMBootstrapTokenMissing, MDMActivationLockBypassMissed, MDMPushRoutingFailure, PostureDeviceNonCompliant, PostureDeviceRecovered:
		if audited != nil {
			return &Ref{Kind: SubjectEnrolment, ID: audited.String()}, nil
		}
	case PostureExceptionExpired:
		if audited == nil {
			return nil, nil
		}
		if scope != nil && *scope == "cohort" {
			return &Ref{Kind: SubjectGroup, ID: audited.String()}, nil
		}
		return &Ref{Kind: SubjectEnrolment, ID: audited.String()}, nil
	case MDMFileVaultRotationAlarm:
		if dataEnrolmentID != nil && canonicalid.Valid(*dataEnrolmentID) {
			return &Ref{Kind: SubjectEnrolment, ID: *dataEnrolmentID}, nil
		}
	case MDMFileVaultRotationFailed:
		if rotationID != nil && canonicalid.Valid(*rotationID) && bridge != nil && bridge.pool != nil {
			var enrolmentID string
			if err := bridge.pool.QueryRow(ctx, `SELECT e.id::text FROM mdm_filevault_rotations r JOIN mdm_enrolments e ON e.device_channel_id=r.device_channel_id AND e.user_channel_id IS NULL WHERE r.id=$1::uuid ORDER BY e.enabled DESC, e.created_at DESC LIMIT 1`, *rotationID).Scan(&enrolmentID); err == nil && canonicalid.Valid(enrolmentID) {
				return &Ref{Kind: SubjectEnrolment, ID: enrolmentID}, nil
			}
		}
	}
	return nil, nil
}

var auditBridgeEventMappings = map[string]EventType{
	string(audit.SensitiveRevealBurst):          SensitiveRevealBurst,
	string(audit.SensitiveValueRead):            SensitiveValueRead,
	"device.enrollment.completed":               EndpointEnrolled,
	"device.retirement.completed":               EndpointRetired,
	"mdm.enrolment.retired":                     EndpointUnenrolled,
	string(audit.HomebrewInventoryAccepted):     InventoryChanged,
	"device.authentication.anomaly":             EndpointAuthenticationAnomaly,
	"device.stopped-reporting":                  EndpointStoppedReporting,
	"operation.target.dead-lettered":            OperationDeadLettered,
	string(audit.MDMPushTokenDead):              MDMPushTokenDead,
	string(audit.MDMEnrolmentInactive):          MDMEnrolmentInactive,
	string(audit.MDMPushRoutingFailure):         MDMPushRoutingFailure,
	string(audit.MDMPushCertificateExpiring):    MDMCredentialExpiring,
	string(audit.MDMPushCertificateRejected):    MDMCredentialExpiring,
	string(audit.MDMBootstrapTokenMissing):      MDMBootstrapTokenMissing,
	string(audit.MDMActivationLockBypassMissed): MDMActivationLockBypassMissed,
	string(audit.MDMFileVaultRotationAlarm):     MDMFileVaultRotationAlarm,
	string(audit.PostureDeviceNonCompliant):     PostureDeviceNonCompliant,
	string(audit.PostureDeviceRecovered):        PostureDeviceRecovered,
	string(audit.PostureExceptionExpired):       PostureExceptionExpired,
	string(audit.OIDCEmergencySignedIn):         EmergencyAccessUsed,
	string(audit.OIDCEmergencyElevated):         EmergencyAccessUsed,
	string(audit.OIDCEmergencyDenied):           EmergencyAccessDenied,
}

func notificationEventForAudit(eventType, targetState string) (EventType, bool) {
	// Only the closed device-refusal class notifies. Expiry, rejected results,
	// unknown outcomes and enrolment changes keep their existing semantics.
	if eventType == "mdm.filevault.rotation-failed" {
		return MDMFileVaultRotationFailed, targetState == "command_failed"
	}
	if eventType == "operation.target.terminal" {
		switch targetState {
		case "failed":
			return OperationFailed, true
		case "succeeded":
			return OperationCompleted, true
		}
		return OperationFailed, false
	}
	if eventType == string(audit.HomebrewInventoryAccepted) {
		// Only an accepted observation that changed the projection is a change.
		return InventoryChanged, targetState == string(audit.InventoryProjectionAdvancedChanged)
	}
	event, ok := auditBridgeEventMappings[eventType]
	return event, ok
}

var _ outbox.Dispatcher = (*AuditBridgeDispatcher)(nil)
