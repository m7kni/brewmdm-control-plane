package obs

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	SurfaceADE            Surface = "ade"
	StepADESync           Step    = "sync"
	StepADEOperator       Step    = "operator-command"
	StepADEAccount        Step    = "account"
	StepADESession        Step    = "session"
	StepADEFetchDevices   Step    = "fetch-devices"
	StepADESyncDevices    Step    = "sync-devices"
	StepADEDefineProfile  Step    = "define-profile"
	StepADEFetchProfile   Step    = "fetch-profile"
	StepADEAssignProfile  Step    = "assign-profile"
	StepADEActivationLock Step    = "activation-lock"
	StepADECredentialLoad Step    = "credential-load" // #nosec G101 -- closed operation label, not credential material.

	CauseADECredentialUnavailable     Cause = "credential-unavailable"      // #nosec G101 -- closed failure classification, not credential material.
	CauseADECredentialInvalid         Cause = "credential-invalid"          // #nosec G101 -- closed failure classification, not credential material.
	CauseADECredentialExpired         Cause = "credential-expired"          // #nosec G101 -- closed failure classification, not credential material.
	CauseADECredentialVersionMismatch Cause = "credential-version-mismatch" // #nosec G101 -- closed failure classification, not credential material.
	CauseADECredentialChanged         Cause = "credential-changed"          // #nosec G101 -- closed failure classification, not credential material.
	CauseADECursorInvalid             Cause = "cursor-invalid"
	CauseADEUpstreamUnavailable       Cause = "upstream-unavailable"
	CauseADEUpstreamRejected          Cause = "upstream-rejected"
	CauseADEInvalidResponse           Cause = "invalid-response"
	CauseADEStorageUnavailable        Cause = "storage-unavailable"
	CauseADECancelled                 Cause = "cancelled"
	CauseADEExpiredCursor             Cause = "EXPIRED_CURSOR"
	CauseADEInvalidCursor             Cause = "INVALID_CURSOR"
	CauseADEExhaustedCursor           Cause = "EXHAUSTED_CURSOR"
	CauseADECursorRequired            Cause = "CURSOR_REQUIRED"
	CauseADEAccessDenied              Cause = "ACCESS_DENIED"
	CauseADETermsNotSigned            Cause = "T_C_NOT_SIGNED"
	CauseADEPageBound                 Cause = "page-bound"
	CauseADEInvalidInput              Cause = "invalid-input"
	CauseADEUnavailable               Cause = "unavailable"
	CauseADEOutputUnavailable         Cause = "output-unavailable"
)

func validADEStep(step Step) bool {
	switch step {
	case StepADESync, StepADEOperator, StepADEAccount, StepADESession, StepADEFetchDevices, StepADESyncDevices, StepADEDefineProfile, StepADEFetchProfile, StepADEAssignProfile, StepADEActivationLock, StepADECredentialLoad:
		return true
	}
	return false
}
func validADECause(cause Cause) bool {
	switch cause {
	case CauseADECredentialUnavailable, CauseADECredentialInvalid, CauseADECredentialExpired, CauseADECredentialVersionMismatch, CauseADECredentialChanged, CauseADECursorInvalid, CauseADEUpstreamUnavailable, CauseADEUpstreamRejected, CauseADEInvalidResponse, CauseADEStorageUnavailable, CauseADECancelled, CauseADEExpiredCursor, CauseADEInvalidCursor, CauseADEExhaustedCursor, CauseADECursorRequired, CauseADEAccessDenied, CauseADETermsNotSigned, CauseADEPageBound, CauseADEInvalidInput, CauseADEUnavailable, CauseADEOutputUnavailable:
		return true
	}
	return false
}

// RecordADEFailure keeps ADE codes out of Refusal.Code (OAuth only). The closed
// cause is the ADE code, the closed step its operation. HTTP status is bounded
// before any signal; the dedicated counter may include that finite dimension.
func RecordADEFailure(ctx context.Context, step Step, cause Cause, status StatusCode) bool {
	refusal := Refusal{Surface: SurfaceADE, Step: step, Cause: cause, Status: status}
	if ctx == nil || !validRefusal(refusal) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	ctx, end := beginRefusal(ctx, refusal)
	defer end()
	attrs := []attribute.KeyValue{attribute.String("step", string(step)), attribute.String("cause", string(cause))}
	fields := []any{"event.kind", "refusal", "brewmdm.surface", string(SurfaceADE), "brewmdm.step", string(step), "error.type", string(cause)}
	if status != 0 {
		attrs = append(attrs, attribute.Int("http.response.status_code", int(status)))
		fields = append(fields, "http.response.status_code", int(status))
	}
	if counter, err := otel.Meter("brewmdm-control-plane/obs").Int64Counter("brewmdm.ade.failures"); err == nil {
		counter.Add(ctx, 1, metric.WithAttributes(attrs...))
	}
	logger.WarnContext(ctx, "brewmdm.ade.refusal", requestAttributes(ctx, fields)...)
	return true
}
