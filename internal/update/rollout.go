package update

import (
	"errors"
	"math/bits"
)

var ErrInvalidRollout = errors.New("invalid endpoint update rollout")

// NewRollout creates the only valid initial rollout state.
func NewRollout() Rollout {
	return Rollout{Rings: RingStates{
		Canary: StateActive,
		Early:  StatePending,
		Broad:  StatePending,
	}}
}

// Promote completes the sole active ring and activates its successor.
func Promote(rollout Rollout) (Rollout, error) {
	if !validRollout(rollout) {
		return Rollout{}, ErrInvalidRollout
	}
	switch rollout.Rings {
	case RingStates{Canary: StateActive, Early: StatePending, Broad: StatePending}:
		rollout.Rings = RingStates{Canary: StateComplete, Early: StateActive, Broad: StatePending}
	case RingStates{Canary: StateComplete, Early: StateActive, Broad: StatePending}:
		rollout.Rings = RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateActive}
	case RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateActive}:
		rollout.Rings = RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateComplete}
	default:
		return Rollout{}, ErrInvalidRollout
	}
	return rollout, nil
}

// Halt terminally halts every ring that has not completed.
func Halt(rollout Rollout) (Rollout, error) {
	if !validRollout(rollout) {
		return Rollout{}, ErrInvalidRollout
	}
	if rollout.Rings.Canary != StateComplete {
		rollout.Rings.Canary = StateHalted
	}
	if rollout.Rings.Early != StateComplete {
		rollout.Rings.Early = StateHalted
	}
	if rollout.Rings.Broad != StateComplete {
		rollout.Rings.Broad = StateHalted
	}
	return rollout, nil
}

// AutomaticHaltRequired reports whether the integer basis-point failure ratio
// strictly exceeds the protocol-provided automatic-halt threshold.
func AutomaticHaltRequired(applied, failed uint64, limits Limits) bool {
	total, carry := bits.Add64(applied, failed, 0)
	if carry != 0 || total == 0 || limits.FailureRatioBasisPointsDenominator == 0 {
		return false
	}
	high, low := bits.Mul64(failed, limits.FailureRatioBasisPointsDenominator)
	ratio, _ := bits.Div64(high, low, total)
	return ratio > limits.AutomaticHaltFailureRatioBasisPoints
}

func validRollout(rollout Rollout) bool {
	switch rollout.Rings {
	case RingStates{Canary: StateActive, Early: StatePending, Broad: StatePending},
		RingStates{Canary: StateComplete, Early: StateActive, Broad: StatePending},
		RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateActive},
		RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateComplete},
		RingStates{Canary: StateHalted, Early: StateHalted, Broad: StateHalted},
		RingStates{Canary: StateComplete, Early: StateHalted, Broad: StateHalted},
		RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateHalted}:
		return true
	default:
		return false
	}
}
