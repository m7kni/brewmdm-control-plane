package auth

import (
	"context"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// freshSessionRefusal records which freshness condition refused and returns the
// public ErrSessionUnavailable wrapped with that closed cause.
//
// The freshness predicates sit behind about fifty callers that test the result
// with errors.Is, so the sentinel's identity and text are unchanged: the
// wrapper unwraps to it and prints it. The cause is recorded here, once, on the
// session surface's freshness step (span, counter and warn log), and carried in
// the error only so the HTTP boundary can attribute the request without
// recording the refusal a second time.
//
// The cause is a closed identifier. Never put a session, user or credential
// identifier, a wrapped driver message or any request data in here.
func freshSessionRefusal(ctx context.Context, cause obs.AuthenticationCause) error {
	if !freshnessCause(cause) {
		cause = obs.CauseSessionFreshnessUnclassifiedRefusal
	}
	obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(cause)})
	return sessionFailure{cause: cause, step: obs.StepFreshness, public: ErrSessionUnavailable}
}

func freshnessCause(cause obs.AuthenticationCause) bool {
	for _, candidate := range sessionFreshnessCauses {
		if candidate == cause {
			return true
		}
	}
	return false
}
