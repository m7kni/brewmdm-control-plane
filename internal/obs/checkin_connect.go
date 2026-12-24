package obs

import (
	"context"
	"net/http"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	SurfaceMDMCheckin         Surface = "mdm-checkin"
	SurfaceMDMConnect         Surface = "mdm-connect"
	StepDeviceCheckin         Step    = "checkin"
	StepDeviceConnect         Step    = "connect"
	StepConnectObsoleteResult Step    = "obsolete-result"

	CauseCheckinAdmissionRefused           Cause = "checkin-admission-refused"
	CauseCheckinBodyRefused                Cause = "checkin-body-refused"
	CauseCheckinSignatureUnavailable       Cause = "checkin-signature-unavailable"
	CauseCheckinSignatureRefused           Cause = "checkin-signature-refused"
	CauseCheckinSignatureMissing           Cause = "checkin-signature-missing"
	CauseCheckinDecodeRefused              Cause = "checkin-decode-refused"
	CauseCheckinServiceUnsupported         Cause = "checkin-service-unsupported"
	CauseCheckinAuthorizationRefused       Cause = "checkin-authorization-refused"
	CauseCheckinAuthorizationUnavailable   Cause = "checkin-authorization-unavailable"
	CauseCheckinPolicyRefused              Cause = "checkin-policy-refused"
	CauseCheckinDeclarationNotFound        Cause = "checkin-declaration-not-found"
	CauseCheckinDeclarativeUnavailable     Cause = "checkin-declarative-unavailable"
	CauseCheckinChannelRebindRefused       Cause = "checkin-channel-rebind-refused"
	CauseCheckinServiceUnauthenticated     Cause = "checkin-service-unauthenticated"
	CauseCheckinAuthenticateUnavailable    Cause = "checkin-authenticate-unavailable"
	CauseCheckinReturnToServiceUnavailable Cause = "checkin-return-to-service-unavailable"
	CauseCheckinServiceDegraded            Cause = "checkin-service-degraded"

	CauseConnectAdmissionRefused      Cause = "connect-admission-refused"
	CauseConnectBodyRefused           Cause = "connect-body-refused"
	CauseConnectSignatureUnavailable  Cause = "connect-signature-unavailable"
	CauseConnectSignatureRefused      Cause = "connect-signature-refused"
	CauseConnectSignatureMissing      Cause = "connect-signature-missing"
	CauseConnectDecodeRefused         Cause = "connect-decode-refused"
	CauseConnectResolutionRefused     Cause = "connect-resolution-refused"
	CauseConnectResolutionUnavailable Cause = "connect-resolution-unavailable"
	CauseConnectReportUnauthenticated Cause = "connect-report-unauthenticated"
	CauseConnectReportUnavailable     Cause = "connect-report-unavailable"
	CauseConnectObsoleteResult        Cause = "connect-obsolete-result"
)

func validDeviceSurfaceStep(surface Surface, step Step) bool {
	switch surface {
	case SurfaceMDMCheckin:
		return step == StepDeviceCheckin
	case SurfaceMDMConnect:
		return step == StepDeviceConnect || step == StepConnectObsoleteResult
	default:
		return false
	}
}

func validDeviceRefusal(r Refusal) bool {
	// OAuth error codes have no meaning on an Apple device transport.
	if r.Code != "" {
		return false
	}
	if r.Surface == SurfaceMDMCheckin && r.Step == StepDeviceCheckin {
		switch r.Cause {
		case CauseCheckinAdmissionRefused, CauseCheckinBodyRefused,
			CauseCheckinSignatureUnavailable, CauseCheckinSignatureRefused, CauseCheckinSignatureMissing,
			CauseCheckinDecodeRefused, CauseCheckinServiceUnsupported,
			CauseCheckinAuthorizationRefused, CauseCheckinAuthorizationUnavailable,
			CauseCheckinPolicyRefused, CauseCheckinDeclarationNotFound,
			CauseCheckinDeclarativeUnavailable, CauseCheckinChannelRebindRefused,
			CauseCheckinServiceUnauthenticated, CauseCheckinAuthenticateUnavailable,
			CauseCheckinReturnToServiceUnavailable, CauseCheckinServiceDegraded:
			return true
		}
	}
	if r.Surface == SurfaceMDMConnect {
		if r.Step == StepConnectObsoleteResult {
			return r.Cause == CauseConnectObsoleteResult
		}
		if r.Step == StepDeviceConnect {
			switch r.Cause {
			case CauseConnectAdmissionRefused, CauseConnectBodyRefused,
				CauseConnectSignatureUnavailable, CauseConnectSignatureRefused, CauseConnectSignatureMissing,
				CauseConnectDecodeRefused, CauseConnectResolutionRefused,
				CauseConnectResolutionUnavailable, CauseConnectReportUnauthenticated,
				CauseConnectReportUnavailable:
				return true
			}
		}
	}
	return false
}

// RecordCheckinBodyRefusal distinguishes the size limit from a failed read.
// A verified client may identify a device in the log only.
func RecordCheckinBodyRefusal(ctx context.Context, cause Cause, tooLarge bool, enrolment uuid.UUID) {
	if cause != CauseCheckinBodyRefused {
		return
	}
	reason := "read-failed"
	if tooLarge {
		reason = "too-large"
		if logger := loggerFromContext(ctx); enrolment != uuid.Nil && logger != nil {
			ctx = WithLogger(ctx, logger.With("mdm.enrolment.id", enrolment.String()))
		}
	}
	recordRefusalWithDetail(ctx, Refusal{
		Surface: SurfaceMDMCheckin, Step: StepDeviceCheckin, Cause: cause, Status: http.StatusBadRequest,
	}, "", "", []attribute.KeyValue{attribute.String("brewmdm.mdm.body_refusal", reason)})
}

// ObserveCheckinMessage accepts only the message variants decoded by the actual
// check-in transport. Unrecognized input is omitted, never recorded verbatim.
func ObserveCheckinMessage(ctx context.Context, message string) {
	switch message {
	case "Authenticate", "TokenUpdate", "CheckOut", "SetBootstrapToken", "GetBootstrapToken", "GetToken", "UserAuthenticate", "DeclarativeManagement", "ReturnToService":
		deviceSpanField(ctx, SurfaceMDMCheckin, StepDeviceCheckin, "brewmdm.mdm.message_type", message)
	}
}

func ObserveConnectStatus(ctx context.Context, status string) {
	switch status {
	case "Acknowledged", "Error", "CommandFormatError", "NotNow", "Idle":
		deviceSpanField(ctx, SurfaceMDMConnect, StepDeviceConnect, "brewmdm.mdm.returned_status", status)
	}
}

// ObserveConnectDelivery admits only request types with existing producers.
// It observes queue metadata, never decodes or retains a secret-bearing body.
// This vocabulary grants no command production or delivery authority.
func ObserveConnectDelivery(ctx context.Context, requestType string) {
	switch requestType {
	case "DeviceInformation", "SecurityInfo", "ProfileList", "CertificateList", "InstalledApplicationList", "UserList",
		"DeclarativeManagement", "InstallProfile", "RemoveProfile", "InstallEnterpriseApplication",
		"DeviceLock", "EraseDevice", "ClearPasscode", "Settings",
		"RestartDevice", "ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop",
		"EnableLostMode", "DisableLostMode", "PlayLostModeSound", "DeviceLocation",
		"SetRecoveryLock", "VerifyRecoveryLock", "RotateFileVaultKey", "ActivationLockBypassCode":
		deviceSpanField(ctx, SurfaceMDMConnect, StepDeviceConnect, "brewmdm.mdm.delivered_request_type", requestType)
	}
}

// Only a matching, active recorder step can receive the closed device detail.
// Serialize with End just like refusal updates; retained contexts are inert.
func deviceSpanField(ctx context.Context, surface Surface, step Step, key attribute.Key, value string) {
	if ctx == nil {
		return
	}
	scope, _ := ctx.Value(stepScopeKey{}).(*stepScope)
	if scope == nil || scope.surface != surface || scope.step != step || !scope.span.SpanContext().Equal(trace.SpanContextFromContext(ctx)) {
		return
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if !scope.ended {
		scope.span.SetAttributes(key.String(value))
	}
}
