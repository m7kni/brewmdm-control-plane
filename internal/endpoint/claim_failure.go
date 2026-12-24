package endpoint

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
)

// errDeviceChannelBusy means that device management holds the Mac's lock.
var errDeviceChannelBusy = errors.New("device management is busy with this Mac")

// claimFailure sorts what stopped a step of an enrolment. An agent ends its
// enrolment on ErrClaimUnavailable (401) and tries again on any other error
// (503). So only an answer about the claim is ErrClaimUnavailable: a check that
// failed without an error, a row that is not there, or a state that another
// package refused. Every other error is a fault that says nothing about the claim.
func claimFailure(err error) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrClaimUnavailable) ||
		errors.Is(err, agentrollout.ErrUnavailable) {
		return ErrClaimUnavailable
	}
	return fmt.Errorf("enrolment step: %w", err)
}

// readerPairFailure is claimFailure for the statements of a confirmed match. The
// schema's reader pair functions refuse a match by raising a check violation.
func readerPairFailure(err error) error {
	if refusal, ok := errors.AsType[*pgconn.PgError](err); ok && refusal.Code == "23514" {
		return ErrClaimUnavailable
	}
	return claimFailure(err)
}
