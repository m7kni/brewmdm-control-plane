package ade

import (
	"fmt"
	"time"
)

type ADEOperation string
type ADEErrorCode string
type ADEError struct {
	Operation  ADEOperation
	Code       ADEErrorCode
	HTTPStatus int
	retryAfter time.Duration
}

// RetryAfter is the parsed provider delay, or zero if none was supplied.
func (e *ADEError) RetryAfter() time.Duration { return e.retryAfter }

// Retryable reports a transient provider status, never a credential denial.
func (e *ADEError) Retryable() bool {
	return e != nil && retryableStatus(e.HTTPStatus) && !credentialRejected(e.Code)
}

func safeOperation(op ADEOperation) ADEOperation {
	switch op {
	case "account", "session", "fetch-devices", "sync-devices", "define-profile", "fetch-profile", "assign-profile", "activation-lock", betaProgrammeOperation, "credential-load":
		return op
	}
	return "credential-load"
}
func safeCode(code ADEErrorCode) ADEErrorCode {
	switch code {
	case "succeeded", "credential-unavailable", "credential-invalid", "credential-expired", "credential-version-mismatch", "credential-changed", "cursor-invalid", "upstream-unavailable", "upstream-rejected", "invalid-response", "storage-unavailable", "cancelled", "EXPIRED_CURSOR", "INVALID_CURSOR", "EXHAUSTED_CURSOR", "CURSOR_REQUIRED", "ACCESS_DENIED", "T_C_NOT_SIGNED", betaProgrammeDisabled:
		return code
	}
	return "upstream-rejected"
}
func safeStatus(status int) int {
	if status >= 100 && status <= 599 {
		return status
	}
	return 0
}
func failure(op ADEOperation, code ADEErrorCode, status int) *ADEError {
	return &ADEError{Operation: safeOperation(op), Code: safeCode(code), HTTPStatus: safeStatus(status)}
}
func (e *ADEError) Error() string {
	if e == nil {
		return "ADE failure"
	}
	return fmt.Sprintf("ADE %s: %s (HTTP %d)", safeOperation(e.Operation), safeCode(e.Code), safeStatus(e.HTTPStatus))
}
func (e ADEError) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(e.Error())) }
