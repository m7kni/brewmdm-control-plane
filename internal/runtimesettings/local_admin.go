package runtimesettings

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

var localAdminRevealDelay = Integer(Shipped, Metadata{
	Key:         "mdm.localAdmin.revealDelaySeconds",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Rotate a managed administrator password after reveal",
	Description: "Time before rotation after the first reveal of a login password. Another reveal does not restart the timer.",
	Scope:       "Macs with an Automated Device Enrolment managed administrator",
	Applies:     "At the next rotation check. Already queued rotations are unchanged.",
}, UnitSeconds, 60, 7*24*60*60, 60*60)

var localAdminMaximumAge = Integer(Shipped, Metadata{
	Key:         "mdm.localAdmin.maximumAgeDays",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Maximum managed administrator password age (days)",
	Description: "Rotate the login password at this age even if nobody has revealed it. A shorter interval set on the enrolment profile still applies.",
	Scope:       "Macs with an Automated Device Enrolment managed administrator",
	Applies:     "At the next rotation check. Already queued rotations are unchanged.",
}, "", 1, 365, 90)

// LocalAdminRotationTiming holds the two limits for automatic rotation.
type LocalAdminRotationTiming struct {
	RevealDelay time.Duration
	MaximumAge  time.Duration
}

// ReadLocalAdminRotationTiming reads both values from the same snapshot. An
// unreadable explicit setting is an error, not a reason to rotate early.
func ReadLocalAdminRotationTiming(ctx context.Context, settings *Store, tx pgx.Tx) (LocalAdminRotationTiming, error) {
	keys := []string{localAdminRevealDelay.Key(), localAdminMaximumAge.Key()}
	var source Source
	var err error
	if tx == nil {
		source, err = settings.read(ctx, keys...)
	} else {
		source, err = settings.ReadInTx(ctx, tx, keys...)
	}
	if err != nil {
		return LocalAdminRotationTiming{}, err
	}
	seconds, err := localAdminRevealDelay.Get(ctx, source)
	if err != nil {
		return LocalAdminRotationTiming{}, err
	}
	days, err := localAdminMaximumAge.Get(ctx, source)
	if err != nil {
		return LocalAdminRotationTiming{}, err
	}
	return LocalAdminRotationTiming{RevealDelay: time.Duration(seconds) * time.Second, MaximumAge: time.Duration(days) * (24 * time.Hour)}, nil
}
