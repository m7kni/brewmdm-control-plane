package iosdestructive

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// OSFactLimits bounds how old an OS-version observation may be and how long a
// Lock or Erase waits for a refresh of a stale one.
type OSFactLimits struct {
	FormatVersion            int `json:"formatVersion"`
	OSFactMaximumAgeSeconds  int `json:"osFactMaximumAgeSeconds"`
	OSFactRefreshWaitSeconds int `json:"osFactRefreshWaitSeconds"`
}

// MaximumAge is the inclusive maximum age of a fresh observation.
func (l OSFactLimits) MaximumAge() time.Duration {
	return time.Duration(l.OSFactMaximumAgeSeconds) * time.Second
}

// RefreshWait is the bounded wait for a refresh to answer.
func (l OSFactLimits) RefreshWait() time.Duration {
	return time.Duration(l.OSFactRefreshWaitSeconds) * time.Second
}

// Limits returns the bounds generated from the pinned protocol's
// destructive-os-fact-limits.v1.json.
func Limits() OSFactLimits {
	return OSFactLimits{
		FormatVersion:            int(protocol.DestructiveOSFactLimitsV1FormatVersion),
		OSFactMaximumAgeSeconds:  int(protocol.DestructiveOSFactLimitsV1OsFactMaximumAgeSeconds),
		OSFactRefreshWaitSeconds: int(protocol.DestructiveOSFactLimitsV1OsFactRefreshWaitSeconds),
	}
}

// OSFact classifies the OS-version observation behind a preflight.
type OSFact string

const (
	// OSFactFresh is a bound observation no older than the maximum age.
	OSFactFresh OSFact = "fresh"
	// OSFactStale is a bound observation older than the maximum age.
	OSFactStale OSFact = "stale"
	// OSFactFuture is a bound observation dated after the server clock.
	OSFactFuture OSFact = "future"
	// OSFactUnknown is no observation, or one whose value or authentication
	// generation no longer matches the device.
	OSFactUnknown OSFact = "unknown"
)

// OSFactStaleAtSend is the note recorded on an operation queued without a
// fresh OS fact.
const OSFactStaleAtSend = "OS fact stale at send"

// ClassifyOSFact applies the maximum age, inclusive at the boundary, to an
// observation already bound to the current value and generation.
func ClassifyOSFact(observation *validationtarget.OSObservation, now time.Time) OSFact {
	if observation == nil {
		return OSFactUnknown
	}
	age := now.Sub(observation.ObservedAt)
	switch {
	case age < 0:
		return OSFactFuture
	case age > Limits().MaximumAge():
		return OSFactStale
	}
	return OSFactFresh
}

// ReadOSFact classifies the current observation without taking locks. It only
// ends a refresh wait; the queue transaction decides again under its locks.
func ReadOSFact(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, enrolment uuid.UUID) (OSFact, error) {
	_, observation, err := validationtarget.ReadWithOSObservation(ctx, db, enrolment)
	if err != nil {
		return OSFactUnknown, err
	}
	var now time.Time
	if err = db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return OSFactUnknown, err
	}
	return ClassifyOSFact(observation, now), nil
}

// unprovenCommandTarget returns the target to build a Lock or Erase for when
// only an unfresh OS version stands between the command and its Apple floor.
// Staleness never refuses these commands, so the version is raised to exactly
// the command's floor: optional keys with a later floor stay refused.
func unprovenCommandTarget(command string, target schema.Target, fact OSFact) (schema.Target, bool) {
	if fact == OSFactFresh || (command != CommandDeviceLock && command != CommandEraseDevice) {
		return schema.Target{}, false
	}
	for _, item := range schema.Items {
		if item.Family != schema.FamilyCommand || item.Name != command || item.Path != "" {
			continue
		}
		for _, support := range item.Support {
			if support.OS != target.OS || support.Introduced == "" || support.Introduced == "n/a" || (support.Removed != "" && support.Removed != "n/a") {
				continue
			}
			raised := target
			raised.OSVersion = support.Introduced
			if raised.OSVersion != target.OSVersion && Eligible(command, raised) == nil {
				return raised, true
			}
		}
	}
	return schema.Target{}, false
}
