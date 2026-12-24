package ade

import (
	"context"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// RecordFailure adapts only the existing closed ADE error. Unknown constructed
// fields receive the same normalization as Error; no provider text is emitted.
func RecordFailure(ctx context.Context, err error) bool {
	var failure *ADEError
	if !errors.As(err, &failure) || failure == nil {
		return false
	}
	step := obs.StepADECredentialLoad
	switch safeOperation(failure.Operation) {
	case "account":
		step = obs.StepADEAccount
	case "session":
		step = obs.StepADESession
	case "fetch-devices":
		step = obs.StepADEFetchDevices
	case "sync-devices":
		step = obs.StepADESyncDevices
	case "define-profile":
		step = obs.StepADEDefineProfile
	case "fetch-profile":
		step = obs.StepADEFetchProfile
	case "assign-profile":
		step = obs.StepADEAssignProfile
	case "activation-lock":
		step = obs.StepADEActivationLock
	}
	cause := obs.CauseADEUpstreamRejected
	switch safeCode(failure.Code) {
	case "credential-unavailable":
		cause = obs.CauseADECredentialUnavailable
	case "credential-invalid":
		cause = obs.CauseADECredentialInvalid
	case "credential-expired":
		cause = obs.CauseADECredentialExpired
	case "credential-version-mismatch":
		cause = obs.CauseADECredentialVersionMismatch
	case "credential-changed":
		cause = obs.CauseADECredentialChanged
	case "cursor-invalid":
		cause = obs.CauseADECursorInvalid
	case "upstream-unavailable":
		cause = obs.CauseADEUpstreamUnavailable
	case "invalid-response":
		cause = obs.CauseADEInvalidResponse
	case "storage-unavailable":
		cause = obs.CauseADEStorageUnavailable
	case "cancelled":
		cause = obs.CauseADECancelled
	case "EXPIRED_CURSOR":
		cause = obs.CauseADEExpiredCursor
	case "INVALID_CURSOR":
		cause = obs.CauseADEInvalidCursor
	case "EXHAUSTED_CURSOR":
		cause = obs.CauseADEExhaustedCursor
	case "CURSOR_REQUIRED":
		cause = obs.CauseADECursorRequired
	case "ACCESS_DENIED":
		cause = obs.CauseADEAccessDenied
	case "T_C_NOT_SIGNED":
		cause = obs.CauseADETermsNotSigned
	}
	return obs.RecordADEFailure(ctx, step, cause, obs.StatusCode(safeStatus(failure.HTTPStatus)))
}
