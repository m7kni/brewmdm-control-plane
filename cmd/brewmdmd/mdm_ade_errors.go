package main

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

var errADEConfiguration = errors.New("ADE operator configuration unavailable")
var errADEDisabled = errors.New("MDM is disabled")
var errADEOutput = errors.New("ADE operator output unavailable")

func recordADECommandFailure(ctx context.Context, err error) {
	var provider *ade.ADEError
	if errors.As(err, &provider) {
		ade.RecordFailure(ctx, err)
		return
	}
	cause := obs.CauseADEUnavailable
	switch {
	case errors.Is(err, adesync.ErrInvalid):
		cause = obs.CauseADEInvalidInput
	case errors.Is(err, adesync.ErrUnavailable):
		cause = obs.CauseADEStorageUnavailable
	case errors.Is(err, ade.ErrCustodyUnavailable):
		cause = obs.CauseADECredentialUnavailable
	case errors.Is(err, errADEOutput):
		cause = obs.CauseADEOutputUnavailable
	}
	obs.RecordADEFailure(ctx, obs.StepADEOperator, cause, 0)
}

// The stderr boundary is independent of configuration/telemetry availability.
// Neither development mode nor an unknown error may disclose provider material.
func logADEOperatorFailure(output io.Writer, arguments []string, err error) bool {
	if len(arguments) == 0 {
		return false
	}
	switch arguments[0] {
	case "mdm-ade", "mdm-import-ade", "mdm-ade-account":
	default:
		return false
	}
	cause := "unavailable"
	switch {
	case errors.Is(err, errADEConfiguration):
		cause = "configuration-unavailable"
	case errors.Is(err, errADEDisabled):
		cause = "disabled"
	case errors.Is(err, adesync.ErrInvalid):
		cause = "invalid-input"
	case errors.Is(err, adesync.ErrUnavailable):
		cause = "storage-unavailable"
	case errors.Is(err, adesync.ErrPageBound):
		cause = "page-bound"
	case errors.Is(err, ade.ErrCustodyUnavailable):
		cause = "credential-unavailable"
	case errors.Is(err, errADEOutput):
		cause = "output-unavailable"
	default:
		var provider *ade.ADEError
		if errors.As(err, &provider) {
			cause = "provider-unavailable"
		}
	}
	attrs := []any{"error.type", cause, "error.subsystem", "ade"}
	// Closed vocabulary only: a required profile key name or a fixed refusal
	// cause, never any value from the operator's input.
	var field *adeProfileFieldError
	switch {
	case errors.As(err, &field):
		attrs = append(attrs, "error.field", field.Field)
	case errors.Is(err, adesync.ErrNonRemovableUnsupervised):
		attrs = append(attrs, "error.cause", "non-removable-requires-supervised")
	}
	slog.New(slog.NewJSONHandler(output, nil)).Error("brewmdmd operator-command failed", attrs...)
	return true
}
