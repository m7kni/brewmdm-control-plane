package applebusiness

import (
	"context"
	"errors"
)

// FailureClass maps any error this package returns onto a closed vocabulary
// for logs and metrics. It never reads error text.
func FailureClass(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, ErrCredentialUnavailable):
		return "credential-unavailable"
	case errors.Is(err, ErrCredentialInvalid):
		return "credential-invalid"
	case errors.Is(err, ErrCredentialExpired):
		return "credential-expired"
	case errors.Is(err, ErrCredentialChanged):
		return "credential-changed"
	case errors.Is(err, ErrUntrustedReference):
		return "untrusted-reference"
	case errors.Is(err, ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrNotFound):
		return "not-found"
	case errors.Is(err, ErrRateLimited):
		return "rate-limited"
	case errors.Is(err, ErrInvalidResponse):
		return "invalid-response"
	case errors.Is(err, ErrUpstream):
		return "upstream"
	case errors.Is(err, ErrInvalidInput):
		return "invalid-input"
	}
	return "other"
}
