package auth

import (
	"context"
	"sync/atomic"
	"time"
)

type callerCheckKey struct{}

type callerCheck struct {
	session Session
	at      time.Time
}

// WithCallerCheck gives a request a place to record that its caller has been
// checked, so a layer above the handler can tell without repeating the check.
func WithCallerCheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, callerCheckKey{}, new(atomic.Pointer[callerCheck]))
}

// MarkCallerChecked records the principal a request was admitted as. Without
// WithCallerCheck it does nothing.
func MarkCallerChecked(ctx context.Context, session Session) {
	if checked, ok := ctx.Value(callerCheckKey{}).(*atomic.Pointer[callerCheck]); ok {
		checked.Store(&callerCheck{session: session, at: time.Now()})
	}
}

// CheckedCaller returns the principal recorded for this request.
func CheckedCaller(ctx context.Context) (Session, bool) {
	check, ok := recordedCallerCheck(ctx)
	return check.session, ok
}

// RecentlyCheckedCaller returns the principal recorded for this request while
// that check is no older than age. A body can take minutes to arrive, and the
// session it was admitted on may have ended by then.
func RecentlyCheckedCaller(ctx context.Context, age time.Duration) (Session, bool) {
	check, ok := recordedCallerCheck(ctx)
	if !ok || time.Since(check.at) > age {
		return Session{}, false
	}
	return check.session, true
}

func recordedCallerCheck(ctx context.Context) (callerCheck, bool) {
	checked, ok := ctx.Value(callerCheckKey{}).(*atomic.Pointer[callerCheck])
	if !ok {
		return callerCheck{}, false
	}
	check := checked.Load()
	if check == nil {
		return callerCheck{}, false
	}
	return *check, true
}
