package activationlock

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ServerUnavailableReason is the closed vocabulary for why organisation-linked
// Activation Lock cannot be enabled on a device. It names no device, account or
// service identifier, so the status read and the refused request can carry it.
type ServerUnavailableReason string

const (
	// ServerUnavailableNotConnected: no Apple Business connection is saved.
	ServerUnavailableNotConnected ServerUnavailableReason = "apple-business-not-connected"
	// ServerUnavailableNotEligible: the device is not a supervised iPhone or
	// iPad enrolled through Automated Device Enrolment.
	ServerUnavailableNotEligible ServerUnavailableReason = "device-not-eligible"
	// ServerUnavailableNotLinked: Apple Business has not yet listed the device
	// under the connected service, or the last sync did not include it.
	ServerUnavailableNotLinked ServerUnavailableReason = "device-not-linked"
	// ServerUnavailableInactive: the enrolment is disabled or checked out.
	ServerUnavailableInactive ServerUnavailableReason = "enrolment-inactive"
)

// ServerUnavailableReasons lists the closed set in the order the console and
// the OpenAPI document present it.
func ServerUnavailableReasons() []ServerUnavailableReason {
	return []ServerUnavailableReason{ServerUnavailableNotConnected, ServerUnavailableNotEligible, ServerUnavailableNotLinked, ServerUnavailableInactive}
}

// ServerUnavailableError is ErrServerBindingStale with the reason attached.
// Its text is the reason alone.
type ServerUnavailableError struct{ Reason ServerUnavailableReason }

func (e *ServerUnavailableError) Error() string {
	return ErrServerBindingStale.Error() + ": " + string(e.Reason)
}

// Is keeps every caller that refuses on ErrServerBindingStale refusing.
func (e *ServerUnavailableError) Is(target error) bool { return target == ErrServerBindingStale }

// serverUnavailable names why no current binding exists once the binding read
// or the active-channel check has refused. An unknown enrolment stays the plain
// ErrServerBindingStale: it has nothing to explain.
func serverUnavailable(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var eligible, active bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(platform,'')='ios' AND enrolment_type='device' AND COALESCE(ade,false) AND supervised, enabled AND NOT checked_out
FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, id).Scan(&eligible, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrServerBindingStale
	}
	if err != nil {
		return err
	}
	reason := ServerUnavailableNotLinked
	switch {
	case !eligible:
		reason = ServerUnavailableNotEligible
	case !active:
		reason = ServerUnavailableInactive
	}
	return &ServerUnavailableError{Reason: reason}
}
