package externaldevicemetadata

import (
	"errors"
	"net/http"
)

type syncFailure string

func (e syncFailure) Error() string { return string(e) }
func (e syncFailure) Unwrap() error { return ErrUnavailable }

// ErrConnectionMaterialUnavailable indicates the saved connection credential could not be resolved.
const ErrConnectionMaterialUnavailable syncFailure = "credential-unavailable"

func graphFailure(status int, tokenRequest bool) error {
	switch {
	case status == http.StatusTooManyRequests:
		return syncFailure("provider-throttled")
	case tokenRequest && (status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden):
		return syncFailure("credential-rejected")
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return syncFailure("permission-denied")
	default:
		return ErrUnavailable
	}
}

// SyncFailureClass is safe for persisted receipts and operator-facing output.
// Never include an upstream URL, body, or error string.
func SyncFailureClass(err error) string {
	var reason syncFailure
	if errors.As(err, &reason) {
		return reason.Error()
	}
	return "external-device-metadata-sync-failed"
}
