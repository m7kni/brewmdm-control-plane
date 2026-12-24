// Package update holds pure endpoint-update rollout decisions.
package update

import "github.com/m7kni/brewmdm-protocol/go/endpointupdate"

import "github.com/m7kni/brewmdm-control-plane/internal/updatevariant"

// SignedRollbackDirective is opaque verified rollback material. The service
// persists and serves it exactly as received; it has no signing authority.
type SignedRollbackDirective []byte

// Ring is the generated closed rollout-ring vocabulary.
type Ring = endpointupdate.RolloutRingV1

const (
	RingCanary = endpointupdate.RolloutRingV1Canary
	RingEarly  = endpointupdate.RolloutRingV1Early
	RingBroad  = endpointupdate.RolloutRingV1Broad
)

// State is the generated closed rollout-ring lifecycle.
type State = endpointupdate.RolloutStateV1

const (
	StatePending  = endpointupdate.RolloutStateV1Pending
	StateActive   = endpointupdate.RolloutStateV1Active
	StateHalted   = endpointupdate.RolloutStateV1Halted
	StateComplete = endpointupdate.RolloutStateV1Complete
)

// RingStates contains every v1 rollout ring explicitly.
type RingStates struct {
	Canary State
	Early  State
	Broad  State
}

// Rollout contains only the release-wide state needed for pure decisions.
type Rollout struct {
	Rings RingStates
}

// Variant is the immutable endpoint build and release trust variant.
type Variant = updatevariant.Variant

const (
	VariantTest       = updatevariant.Test
	VariantProduction = updatevariant.Production
)

// Limits are supplied by composition from the generated protocol bindings.
// This package deliberately does not contain a numeric rollout default.
type Limits struct {
	MaximumConcurrentStagingPerRing      uint64
	AssignmentPollIntervalFloorSeconds   uint64
	AutomaticHaltFailureRatioBasisPoints uint64
	FailureRatioBasisPointsDenominator   uint64
}

func (states RingStates) state(ring Ring) (State, bool) {
	switch ring {
	case RingCanary:
		return states.Canary, true
	case RingEarly:
		return states.Early, true
	case RingBroad:
		return states.Broad, true
	default:
		return "", false
	}
}
