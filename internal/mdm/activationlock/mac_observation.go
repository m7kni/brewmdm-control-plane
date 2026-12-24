package activationlock

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// MacLockState is the state of the Apple Business read path, not a hardware capability.
type MacLockState string

const (
	MacLockLocked        MacLockState = "locked"
	MacLockUnlocked      MacLockState = "unlocked"
	MacLockUnknown       MacLockState = "unknown"
	MacLockUnsupported   MacLockState = "unsupported"
	MacLockNotApplicable MacLockState = "not-applicable"
)

// MacObservation exposes only a status and, for an observed state, its source and time.
type MacObservation struct {
	State      MacLockState `json:"state"`
	Source     *string      `json:"source"`
	ObservedAt *time.Time   `json:"observedAt"`
}

type macObservationTarget struct {
	active, deviceEnrolment, supervisionKnown, supervised, ade bool
}

// readMacObservation uses the persisted Apple Business projection in the same
// authorised snapshot as the enrolment. It never contacts Apple.
func (s *Service) readMacObservation(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, target macObservationTarget) (*MacObservation, error) {
	unknown := &MacObservation{State: MacLockUnknown}
	switch {
	case !target.active:
		return unknown, nil
	case !target.deviceEnrolment:
		return &MacObservation{State: MacLockNotApplicable}, nil
	case !target.supervisionKnown:
		return unknown, nil
	case !target.supervised:
		return &MacObservation{State: MacLockUnsupported}, nil
	case !target.ade:
		return unknown, nil
	}

	settings := runtimesettings.NewStore(s.pool, runtimesettings.Shipped).InTx(tx)
	binding, err := runtimesettings.AppleBusinessBinding.Get(ctx, settings)
	if err != nil {
		return nil, err
	}
	server, _, valid := runtimesettings.ParseAppleBusinessBinding(binding)
	if !valid {
		return unknown, nil
	}
	observation, err := applebusiness.ObservationTx(ctx, tx, applebusiness.MDMServerID(server), enrolment)
	if err != nil {
		return nil, err
	}
	if observation.State != applebusiness.CorrelationCorrelated || observation.ProductFamily != "Mac" ||
		observation.ActivationLock == nil || observation.DetailObservedAt == nil {
		return unknown, nil
	}
	state := MacLockUnlocked
	if observation.ActivationLock.Locked {
		state = MacLockLocked
	}
	source, observed := "apple-business", observation.DetailObservedAt.UTC()
	return &MacObservation{State: state, Source: &source, ObservedAt: &observed}, nil
}
