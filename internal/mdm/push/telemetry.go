package push

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/micromdm/nanomdm/push/nanopush"
)

type sendFailure struct {
	stage         string
	err           error
	status        int
	providerReply bool // A confirmed APNs rejection for the requested token.
}

func (failure *sendFailure) Error() string { return "MDM push " + failure.stage + " failed" }
func (failure *sendFailure) Unwrap() error { return failure.err }

func isProviderReply(err error) bool {
	var failure *sendFailure
	return errors.As(err, &failure) && failure.providerReply
}

// sendAttempt keeps transport telemetry independent of durable queue completion.
func sendAttempt(ctx context.Context, enrolment Enrolment, send func(context.Context) (Outcome, error)) (Outcome, error) {
	attemptCtx, end, err := obs.StartMDMPushAttempt(ctx)
	if err != nil {
		return OutcomeUnknown, err
	}
	defer end()
	outcome, sendErr := send(attemptCtx)
	recordAttempt(attemptCtx, enrolment, outcome, sendErr)
	return outcome, sendErr
}

func recordAttempt(ctx context.Context, enrolment Enrolment, outcome Outcome, err error) {
	stage, cause := "complete", "none"
	if err != nil {
		stage, cause = "unknown", "unavailable"
		var failure *sendFailure
		if errors.As(err, &failure) {
			stage = failure.stage
		}
		var network net.Error
		var certificate *tls.CertificateVerificationError
		var unknownAuthority x509.UnknownAuthorityError
		var apns *nanopush.JSONPushError
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			cause = "timeout"
		case errors.Is(err, context.Canceled):
			cause = "cancelled"
		case errors.As(err, &certificate), errors.As(err, &unknownAuthority):
			cause = "tls"
		case isServerGoAway(err):
			cause = "http2"
		case errors.As(err, &apns):
			cause = "apns"
		case errors.As(err, &network):
			if network.Timeout() {
				cause = "timeout"
			} else {
				cause = "network"
			}
		}
	}
	obs.RecordMDMPushAttempt(ctx, enrolment.ID, string(outcome), stage, cause)
}
