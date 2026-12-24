package auth

import (
	"context"
	"sync/atomic"
)

// Step-up (#1550). Routine Owner work runs on the normal signed-in session.
// Sensitive operations (secret reveals, destructive or irreversible device
// actions, who can administer, instance trust anchors) still need a proof
// inside authz.FreshnessWindow. When such a check refuses only because the
// session's proof is older than the window, the request is marked here so the
// HTTP boundary can answer with the distinct "step-up-required" refusal and
// the console can confirm in place with the identity provider, refresh this
// same session and retry the original request.
//
// The mark is advisory. It never authorises anything: the refused check has
// already refused, and the retried request is decided afresh.

type stepUpSignalKey struct{}

type stepUpSignal struct{ required atomic.Bool }

// WithStepUpSignal returns a context that collects step-up refusals for one
// request. The HTTP boundary installs it once per request.
func WithStepUpSignal(ctx context.Context) context.Context {
	if ctx == nil {
		return ctx
	}
	if _, ok := ctx.Value(stepUpSignalKey{}).(*stepUpSignal); ok {
		return ctx
	}
	return context.WithValue(ctx, stepUpSignalKey{}, &stepUpSignal{})
}

// StepUpRequired reports whether a step-up check in this request refused only
// because the session lacked a proof inside the freshness window.
func StepUpRequired(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	signal, ok := ctx.Value(stepUpSignalKey{}).(*stepUpSignal)
	return ok && signal.required.Load()
}

// RecordStepUpRequired marks the request as refused for a stale proof alone.
// Only a freshness predicate that has otherwise accepted the session, its
// user, its credential provenance and the capability may call it; any other
// refusal stays a plain forbidden answer.
func RecordStepUpRequired(ctx context.Context) {
	if ctx == nil {
		return
	}
	if signal, ok := ctx.Value(stepUpSignalKey{}).(*stepUpSignal); ok {
		signal.required.Store(true)
	}
}
