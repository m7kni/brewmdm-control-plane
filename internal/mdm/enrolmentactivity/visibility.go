// Package enrolmentactivity labels MDM inactivity for display only.
package enrolmentactivity

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Inactivity reports a stale, observed MDM check-in without changing enrolment state.
type Inactivity struct {
	LastSeenAt      time.Time `json:"lastSeenAt"`
	HiddenByDefault bool      `json:"hiddenByDefault"`
}

// Policy evaluates a page against one cutoff from the database clock.
type Policy struct {
	cutoff time.Time
	hide   bool
}

// ReadPolicy reads the same presentation policy for MDM-only and dual-channel devices.
func ReadPolicy(ctx context.Context, tx pgx.Tx, settings *runtimesettings.Store) (Policy, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Policy{}, err
	}
	hideDays := runtimesettings.HideInactiveMDMAfterDays.GetOrDefault(ctx, settings.InTx(tx))
	return policyAt(now, hideDays, runtimesettings.MDMInactivityLabelDays()), nil
}

func policyAt(now time.Time, hideDays, labelDays int64) Policy {
	days := labelDays
	if hideDays > 0 {
		days = hideDays
	}
	return Policy{cutoff: now.UTC().AddDate(0, 0, -int(days)), hide: hideDays > 0}
}

// Classify returns no label for historical rows, absent contact or contact after the cutoff.
func (p Policy) Classify(active bool, lastSeen time.Time) *Inactivity {
	if !active || lastSeen.IsZero() || lastSeen.After(p.cutoff) {
		return nil
	}
	return &Inactivity{LastSeenAt: lastSeen.UTC(), HiddenByDefault: p.hide}
}
