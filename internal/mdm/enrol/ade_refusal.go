package enrol

import (
	"context"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Every refusal on the ADE enrolment route names a closed step and cause (see
// obs.SurfaceADEEnrol). The values below carry that pair through the issuer
// pipeline as ordinary errors, without changing how any caller matches them:
// errors.Is against ErrIdentityRefused and the bridge's refusal still holds and
// public messages are unchanged. Only the handler records them.

// identityRefusal is ErrIdentityRefused tagged with the refusing step and the
// closed cause of the check that fired.
type identityRefusal struct {
	step  obs.Step
	cause obs.Cause
}

func (r identityRefusal) Error() string          { return ErrIdentityRefused.Error() }
func (r identityRefusal) Unwrap() error          { return ErrIdentityRefused }
func (r identityRefusal) ClosedCause() obs.Cause { return r.cause }
func (r identityRefusal) ClosedRefusal() obs.Refusal {
	return obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: r.step, Cause: r.cause}
}

// identityRefused is the ADE issuer's refusal at one named step and cause.
func identityRefused(step obs.Step, cause obs.Cause) error {
	return identityRefusal{step: step, cause: cause}
}

// identityRefusedFrom keeps the identity refusal an issuer stage has always
// returned, and names the cause the inner error carries (a bridge or
// MachineInfo cause), or the shared dependency cause when it carries none.
func identityRefusedFrom(step obs.Step, err error) error {
	return identityRefused(step, adeEnrolCause(err))
}

// adeRecheckRefusal is the identity refusal ADE SCEP persistence returns when
// its final recheck (the bridge's, or the native origin comparison) fails or
// the request ended. It is the same outward ErrIdentityRefused as ever, now
// carrying the closed cause of the inner check, so the SCEP route can record
// which bridge check refused. A clean recheck on a live context returns nil.
func adeRecheckRefusal(ctx context.Context, err error) error {
	switch {
	case err != nil:
		return identityRefused(obs.StepADEEnrolCommit, closedCauseOrDependency(err))
	case ctx.Err() != nil:
		return ErrIdentityRefused
	}
	return nil
}

// adeStageFailure is any error leaving one pipeline step, carrying that step
// and the closed cause derived from the chain.
type adeStageFailure struct {
	step  obs.Step
	cause obs.Cause
	err   error
}

func (f adeStageFailure) Error() string          { return f.err.Error() }
func (f adeStageFailure) Unwrap() error          { return f.err }
func (f adeStageFailure) ClosedCause() obs.Cause { return f.cause }
func (f adeStageFailure) ClosedRefusal() obs.Refusal {
	return obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: f.step, Cause: f.cause}
}

// adeEnrolCause prefers the verifier's closed cause on the ADE enrolment
// route. SCEP keeps the shared bridge's own cause.
func adeEnrolCause(err error) obs.Cause {
	if cause, ok := adebridge.ADEEnrolMachineInfoCause(err); ok {
		return cause
	}
	return closedCauseOrDependency(err)
}

// closedCauseOrDependency uses the shared closed cause, request cancellation
// or the dependency fallback. It never uses error text.
func closedCauseOrDependency(err error) obs.Cause {
	if cause, ok := obs.CauseOf(err); ok {
		return cause
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return obs.CauseADEEnrolRequestCancelled
	}
	return obs.CauseADEEnrolDependencyUnavailable
}

// adeStage attaches a pipeline step to err. An error that already names its own
// step and cause (an identity refusal or an earlier stage) keeps both.
func adeStage(step obs.Step, err error) error {
	if err == nil {
		return nil
	}
	if _, named := obs.RefusalOf(err); named {
		return err
	}
	return adeStageFailure{step: step, cause: adeEnrolCause(err), err: err}
}

// adeFail attaches a pipeline step and an explicit closed cause to err.
func adeFail(step obs.Step, cause obs.Cause, err error) error {
	if err == nil {
		err = ErrIdentityRefused
	}
	return adeStageFailure{step: step, cause: cause, err: err}
}

// adeEnrolRefusal resolves the closed refusal for a failed step: the pair the
// error itself carries, else the handler's fallback step with the derived cause.
func adeEnrolRefusal(fallback obs.Step, err error) obs.Refusal {
	if refusal, ok := obs.RefusalOf(err); ok && refusal.Surface == obs.SurfaceADEEnrol {
		return refusal
	}
	return obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: fallback, Cause: adeEnrolCause(err)}
}

// closedADEEnrolRefusal normalises a refusal for the ADE enrolment surface. A
// value outside the closed vocabulary is a producer defect: it records the
// shared dependency cause on the same step rather than going silent.
func closedADEEnrolRefusal(refusal obs.Refusal, status int) obs.Refusal {
	refusal.Surface = obs.SurfaceADEEnrol
	refusal.Status = obs.StatusCode(status)
	if !obs.ValidRefusal(refusal) {
		refusal.Cause = obs.CauseADEEnrolDependencyUnavailable
	}
	return refusal
}

// recordADEEnrolRefusal is the one emission point for the ADE enrolment route:
// a step span with error status, one brewmdm.refusals count and one warn log.
func recordADEEnrolRefusal(ctx context.Context, refusal obs.Refusal, status int) {
	obs.RecordRefusal(ctx, closedADEEnrolRefusal(refusal, status))
}

// recordADEEnrolRefusalOf is recordADEEnrolRefusal for a refusal that came from
// err: an assignment refusal whose error carries the readback age evidence
// records it as numeric span and log attributes. Nothing else changes.
func recordADEEnrolRefusalOf(ctx context.Context, refusal obs.Refusal, status int, err error) {
	if readback, ok := obs.ReadbackOf(err); ok {
		obs.RecordADEEnrolRefusalWithReadback(ctx, closedADEEnrolRefusal(refusal, status), readback)
		return
	}
	recordADEEnrolRefusal(ctx, refusal, status)
}
