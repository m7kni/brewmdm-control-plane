package auth

import (
	"context"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// sessionFailure tags a session-gate refusal with the exact branch that
// produced it.
//
// AuthorizeSession is the gate behind every Owner route and refuses malformed,
// unknown, revoked, expired and scope-substituted credentials with one
// indistinguishable outcome. That property is worth keeping and it made the
// gate undiagnosable, so the cause travels inside the error to the one place
// that logs it. The wrapper unwraps to and prints the exact error the branch
// used to return, so every existing errors.Is and every HTTP response keeps
// its meaning; only the closed cause rides along, for request attribution.
//
// The cause is a closed identifier. Never put a session token, CSRF token,
// digest, user identifier or wrapped driver message in here.
type sessionFailure struct {
	cause  obs.AuthenticationCause
	step   obs.Step
	public error
}

func (failure sessionFailure) Error() string { return failure.public.Error() }

func (failure sessionFailure) Unwrap() error { return failure.public }

// ClosedRefusal names the closed (surface, step, cause) triple this refusal
// represents, so the HTTP boundary can attribute the request without reading
// error text. It carries vocabulary only.
func (failure sessionFailure) ClosedRefusal() obs.Refusal {
	return obs.Refusal{Surface: obs.SurfaceSession, Step: failure.step, Cause: obs.Cause(failure.cause)}
}

// sessionUnavailable tags a branch that refuses with the public
// ErrSessionUnavailable.
func sessionUnavailable(cause obs.AuthenticationCause) error {
	return sessionFailure{cause: cause, step: obs.StepAuthentication, public: ErrSessionUnavailable}
}

// taggedSessionFailure tags a branch whose public error is not the sentinel, so
// an unexpected driver failure keeps reaching the caller unchanged.
func taggedSessionFailure(cause obs.AuthenticationCause, public error) error {
	return sessionFailure{cause: cause, step: obs.StepAuthentication, public: public}
}

// SessionOutage reports whether AuthorizeSession failed because the server
// could not decide, rather than because it refused the session. An error it does
// not recognise counts as an outage: both answers deny, and only a refusal may
// tell a person they are signed out.
func SessionOutage(err error) bool {
	var failure sessionFailure
	if !errors.As(err, &failure) {
		return err != nil && !errors.Is(err, ErrSessionUnavailable)
	}
	switch failure.cause {
	case obs.CauseSessionNotFound, obs.CauseSessionScopeUnknown, obs.CauseSessionCredentialLengthInvalid,
		obs.CauseSessionIdleTimeout, obs.CauseSessionAbsoluteLifetime:
		return false
	}
	return true
}

// sessionCauses is the complete set of causes the session gate may emit. It is
// the vocabulary a log reader greps against, and reportSessionFailure refuses
// anything outside it so a cause belonging to another subsystem cannot be
// attributed to the session gate.
var sessionCauses = []obs.AuthenticationCause{
	obs.CauseSessionStoreUnavailable,
	obs.CauseSessionScopeUnknown,
	obs.CauseSessionCredentialLengthInvalid,
	obs.CauseSessionClockUnreadable,
	obs.CauseSessionLookupFailed,
	obs.CauseSessionNotFound,
	obs.CauseSessionRowIncomplete,
	obs.CauseSessionTouchFailed,
	obs.CauseSessionUnclassifiedRefusal,
	obs.CauseSessionIdleTimeout,
	obs.CauseSessionAbsoluteLifetime,
	obs.CauseSessionLifetimeUnreadable,
}

// sessionFreshnessCauses is the complete set of causes the freshness predicates
// may emit, one per condition they fold into ErrSessionUnavailable.
var sessionFreshnessCauses = []obs.AuthenticationCause{
	obs.CauseSessionFreshnessInputInvalid,
	obs.CauseSessionFreshnessPrincipalUnresolved,
	obs.CauseSessionFreshnessRoleNotOwner,
	obs.CauseSessionFreshnessOutsideWindow,
	obs.CauseSessionFreshnessUnclassifiedRefusal,
}

func sessionCause(cause obs.AuthenticationCause) bool {
	for _, candidate := range sessionCauses {
		if candidate == cause {
			return true
		}
	}
	return false
}

// reportedSessionFailure emits exactly one record naming the branch that
// refused and returns the error the branch chose to expose. An untagged error -
// a transaction that could not be acquired, begun or committed - reports the
// unclassified cause, so an unexplained refusal is still visible.
//
// No route is attached: the session gate runs behind every Owner route, so the
// route of the enclosing request is carried by the request record instead.
func reportedSessionFailure(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	cause := obs.CauseSessionUnclassifiedRefusal
	var failure sessionFailure
	if errors.As(err, &failure) && sessionCause(failure.cause) {
		cause = failure.cause
	}
	obs.RecordAuthenticationFailure(ctx, obs.AuthenticationFailure{
		Subsystem: obs.AuthenticationSubsystemSession,
		Cause:     cause,
	})
	// The wrapper is returned as is: it prints and unwraps to exactly the error
	// the branch chose to expose, so every errors.Is and every response is
	// unchanged, and it lets the HTTP boundary attribute the request to the
	// closed (session, authentication, cause) triple without recording the
	// refusal a second time. A joined rollback error keeps both halves.
	return err
}
