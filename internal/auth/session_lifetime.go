package auth

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
)

// GeneralSessionLifetimes are the idle timeout and absolute lifetime of a
// general (console) browser session (#1567).
type GeneralSessionLifetimes struct {
	Idle     time.Duration
	Absolute time.Duration
}

// GeneralSessionLifetimeSource answers the lifetimes in force. It reads through
// the caller's transaction, which already holds the session it is applied to,
// so a change reaches every session at its next check and no second pool
// connection is taken under the held one. An error refuses the request rather
// than guess a lifetime.
type GeneralSessionLifetimeSource func(context.Context, pgx.Tx) (GeneralSessionLifetimes, error)

var generalSessionLifetimeSource atomic.Pointer[GeneralSessionLifetimeSource]

// UseGeneralSessionLifetimes installs the process's lifetime source and returns
// the one it replaces, so a test can restore it. The server installs the
// runtime settings before it serves; without a source the protocol's browser
// authentication lifetimes apply, which are also the settings' shipped
// defaults. The one source is read by every sign-in, by the session gate, the
// session read and refresh, by ResolveSessionPrincipal and the checks built on
// it, by the step-up window and both step-ups, and, through
// BoundGeneralSessionExpiry, by the FileVault reveal's own admission. A
// statement that only compares the stored expiry columns does not read it, so
// code that authenticates a session itself must use one of those.
func UseGeneralSessionLifetimes(source GeneralSessionLifetimeSource) GeneralSessionLifetimeSource {
	var next *GeneralSessionLifetimeSource
	if source != nil {
		next = &source
	}
	previous := generalSessionLifetimeSource.Swap(next)
	if previous == nil {
		return nil
	}
	return *previous
}

// ProtocolGeneralSessionLifetimes are the browser authentication manifest's
// general-session lifetimes: the shipped defaults.
func ProtocolGeneralSessionLifetimes() GeneralSessionLifetimes {
	limits := browserAuthority()
	return GeneralSessionLifetimes{Idle: limits.GeneralSessionIdleLifetime, Absolute: limits.GeneralSessionAbsoluteLifetime}
}

// ErrSessionLifetimesUnavailable is a lifetime source that could not answer.
// It always refuses.
var ErrSessionLifetimesUnavailable = errors.New("general session lifetimes are unavailable")

type lifetimeSourceKey struct{}

// withGeneralSessionLifetimeSource scopes a lifetime source to one context, so
// this package's tests can drive the gate in parallel without the process-wide
// source. Only this package can set it.
func withGeneralSessionLifetimeSource(ctx context.Context, source GeneralSessionLifetimeSource) context.Context {
	return context.WithValue(ctx, lifetimeSourceKey{}, source)
}

func lifetimeSourceInForce(ctx context.Context) *GeneralSessionLifetimeSource {
	if scoped, ok := ctx.Value(lifetimeSourceKey{}).(GeneralSessionLifetimeSource); ok && scoped != nil {
		return &scoped
	}
	return generalSessionLifetimeSource.Load()
}

func generalSessionLifetimes(ctx context.Context, tx pgx.Tx) (GeneralSessionLifetimes, error) {
	source := lifetimeSourceInForce(ctx)
	if source == nil {
		return ProtocolGeneralSessionLifetimes(), nil
	}
	lifetimes, err := (*source)(ctx, tx)
	if err != nil {
		return GeneralSessionLifetimes{}, fmt.Errorf("%w: %w", ErrSessionLifetimesUnavailable, err)
	}
	if lifetimes.Idle <= 0 || lifetimes.Absolute <= 0 {
		return GeneralSessionLifetimes{}, ErrSessionLifetimesUnavailable
	}
	return lifetimes, nil
}

// mintLifetimes is what a new session is issued with: its idle window never
// runs past its absolute end.
func (lifetimes GeneralSessionLifetimes) mintLifetimes() (time.Duration, time.Duration) {
	return min(lifetimes.Idle, lifetimes.Absolute), lifetimes.Absolute
}

// SessionEndReason says why a general session ended on its own. It is shown
// only to the browser that still presents that session's exact credentials.
type SessionEndReason string

const (
	// SessionEndedIdleTimeout: the session made no request for the idle timeout.
	SessionEndedIdleTimeout SessionEndReason = "idle-timeout"
	// SessionEndedAbsoluteLifetime: the session reached its absolute lifetime.
	SessionEndedAbsoluteLifetime SessionEndReason = "absolute-lifetime"
)

// generalSessionBounds are a stored general session's idle and absolute expiry
// under the lifetimes in force.
type generalSessionBounds struct {
	idle     time.Time
	absolute time.Time
}

// boundGeneralSession applies the lifetimes in force to a stored session. The
// result is never later than what is stored: a request never extends a session
// past the end it was issued with, so a longer absolute lifetime applies from
// the next sign-in and a longer idle timeout from the session's next renewing
// request, while a shorter one of either applies at once.
func boundGeneralSession(lifetimes GeneralSessionLifetimes, createdAt, lastSeenAt time.Time, storedIdle, storedAbsolute pgtype.Timestamptz) generalSessionBounds {
	absolute := earliest(createdAt.Add(lifetimes.Absolute), storedAbsolute)
	idle := earliest(lastSeenAt.Add(lifetimes.Idle), storedIdle)
	if idle.After(absolute) {
		idle = absolute
	}
	return generalSessionBounds{idle: idle.UTC(), absolute: absolute.UTC()}
}

// earliest is the earlier of candidate and a stored timestamp, reading
// +infinity as no bound and -infinity as long past.
func earliest(candidate time.Time, stored pgtype.Timestamptz) time.Time {
	switch {
	case !stored.Valid || stored.InfinityModifier == pgtype.Infinity:
		return candidate
	case stored.InfinityModifier == pgtype.NegativeInfinity:
		return time.Unix(0, 0).UTC()
	case stored.Time.Before(candidate):
		return stored.Time
	default:
		return candidate
	}
}

// endedAt names why the bounded session has ended by now, or "" while it is
// live. An idle window that closed before the absolute end is an idle
// timeout; one capped at the absolute end is the absolute lifetime.
func (bounds generalSessionBounds) endedAt(now time.Time) SessionEndReason {
	switch {
	case bounds.idle.After(now):
		return ""
	case bounds.idle.Before(bounds.absolute):
		return SessionEndedIdleTimeout
	default:
		return SessionEndedAbsoluteLifetime
	}
}

// storedEndReason classifies a stored session that has already expired by its
// own columns, by the same rule as endedAt.
func storedEndReason(idle, absolute pgtype.Timestamptz) SessionEndReason {
	idleAt, absoluteAt := earliest(time.Unix(1<<40, 0), idle), earliest(time.Unix(1<<40, 0), absolute)
	if idleAt.Before(absoluteAt) {
		return SessionEndedIdleTimeout
	}
	return SessionEndedAbsoluteLifetime
}

// endGeneralSession writes the bounds under which a session ended, so it stays
// ended whatever the lifetimes later become and every other reader of its
// expiry columns agrees. It only ever lowers them.
func endGeneralSession(ctx context.Context, tx pgx.Tx, sessionID pgtype.UUID, bounds generalSessionBounds) error {
	rows, err := authdb.New(tx).EndGeneralSession(ctx, authdb.EndGeneralSessionParams{
		ID: sessionID, IdleExpiresAt: pgconv.Timestamptz(bounds.idle.UTC()), AbsoluteExpiresAt: pgconv.Timestamptz(bounds.absolute.UTC()),
	})
	if err != nil {
		return fmt.Errorf("end general session: %w", err)
	}
	if rows != 1 {
		return errors.New("end general session did not affect one row")
	}
	return nil
}

// applyGeneralSessionLifetimes bounds a live general session row by lifetimes
// and, when they have ended it by now, records the end through tx; the caller
// commits tx and refuses the session.
func applyGeneralSessionLifetimes(ctx context.Context, tx pgx.Tx, lifetimes GeneralSessionLifetimes, sessionID pgtype.UUID, createdAt, lastSeenAt, storedIdle, storedAbsolute pgtype.Timestamptz, now time.Time) (generalSessionBounds, SessionEndReason, error) {
	bounds := boundGeneralSession(lifetimes, createdAt.Time, lastSeenAt.Time, storedIdle, storedAbsolute)
	reason := bounds.endedAt(now)
	if reason != "" {
		if err := endGeneralSession(ctx, tx, sessionID, bounds); err != nil {
			return generalSessionBounds{}, "", err
		}
	}
	return bounds, reason, nil
}

// GeneralSessionExpiry is a stored general session's expiry columns and the two
// instants the lifetimes in force are counted from.
type GeneralSessionExpiry struct {
	CreatedAt  pgtype.Timestamptz
	LastSeenAt pgtype.Timestamptz
	Idle       pgtype.Timestamptz
	Absolute   pgtype.Timestamptz
}

// BoundGeneralSessionExpiry lowers a stored general session's idle and absolute
// expiry to the lifetimes in force, read through tx. It is for a check inside
// the caller's own transaction: it writes nothing, so the end is recorded by
// the next session gate or session read. An unreadable lifetime is an error,
// never the stored expiry. Without an installed source the stored expiry, as
// issued under the protocol's lifetimes, stands.
func BoundGeneralSessionExpiry(ctx context.Context, tx pgx.Tx, stored GeneralSessionExpiry) (GeneralSessionExpiry, error) {
	if lifetimeSourceInForce(ctx) == nil {
		return stored, nil
	}
	lifetimes, err := generalSessionLifetimes(ctx, tx)
	if err != nil {
		return GeneralSessionExpiry{}, err
	}
	for _, instant := range []pgtype.Timestamptz{stored.CreatedAt, stored.LastSeenAt} {
		if !instant.Valid || instant.InfinityModifier != pgtype.Finite {
			return GeneralSessionExpiry{}, ErrSessionUnavailable
		}
	}
	if !stored.Idle.Valid || !stored.Absolute.Valid {
		return GeneralSessionExpiry{}, ErrSessionUnavailable
	}
	bounds := boundGeneralSession(lifetimes, stored.CreatedAt.Time, stored.LastSeenAt.Time, stored.Idle, stored.Absolute)
	stored.Idle, stored.Absolute = pgconv.Timestamptz(bounds.idle.UTC()), pgconv.Timestamptz(bounds.absolute.UTC())
	return stored, nil
}

// generalSessionEnd says why the lifetimes in force have ended, by now, the
// general session whose row the caller has just proved or locked in tx, or ""
// while it is live. Without an installed source the caller's own comparison of
// the stored expiry is the whole check.
func generalSessionEnd(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, now time.Time) (SessionEndReason, error) {
	if lifetimeSourceInForce(ctx) == nil {
		return "", nil
	}
	var stored GeneralSessionExpiry
	if err := tx.QueryRow(ctx, `SELECT created_at, last_seen_at, idle_expires_at, absolute_expires_at
FROM sessions WHERE id = $1 AND scope = 'general'`, sessionID).Scan(&stored.CreatedAt, &stored.LastSeenAt, &stored.Idle, &stored.Absolute); err != nil {
		return "", err
	}
	bounded, err := BoundGeneralSessionExpiry(ctx, tx, stored)
	if err != nil {
		return "", err
	}
	return generalSessionBounds{idle: bounded.Idle.Time, absolute: bounded.Absolute.Time}.endedAt(now), nil
}

// requireGeneralSessionLive refuses a session generalSessionEnd says has ended.
func requireGeneralSessionLive(ctx context.Context, tx pgx.Tx, sessionID uuid.UUID, now time.Time) error {
	reason, err := generalSessionEnd(ctx, tx, sessionID, now)
	if err != nil {
		return err
	}
	if reason != "" {
		return ErrSessionUnavailable
	}
	return nil
}

// sessionEndedError carries an ended session out of the transaction that
// recorded it, so the transaction commits and the caller still refuses with
// the gate's one public outcome and the cause that names the bound.
type sessionEndedError struct{ reason SessionEndReason }

func (err sessionEndedError) Error() string { return "general session ended: " + string(err.reason) }

func (err sessionEndedError) Unwrap() error { return err.failure() }

func (err sessionEndedError) failure() error {
	if err.reason == SessionEndedIdleTimeout {
		return sessionUnavailable(obs.CauseSessionIdleTimeout)
	}
	return sessionUnavailable(obs.CauseSessionAbsoluteLifetime)
}
