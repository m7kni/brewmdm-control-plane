package update

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

var testLimits = Limits{
	MaximumConcurrentStagingPerRing:      endpointupdate.EndpointUpdateRolloutV1MaximumConcurrentStagingPerRing,
	AssignmentPollIntervalFloorSeconds:   endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds,
	AutomaticHaltFailureRatioBasisPoints: endpointupdate.EndpointUpdateRolloutV1AutomaticHaltFailureRatioBasisPoints,
	FailureRatioBasisPointsDenominator:   endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator,
}

func TestNewRolloutActivatesCanaryOnly(t *testing.T) {
	rollout := NewRollout()

	if rollout.Rings.Canary != StateActive {
		t.Fatalf("canary state = %q, want %q", rollout.Rings.Canary, StateActive)
	}
	if rollout.Rings.Early != StatePending {
		t.Fatalf("early state = %q, want %q", rollout.Rings.Early, StatePending)
	}
	if rollout.Rings.Broad != StatePending {
		t.Fatalf("broad state = %q, want %q", rollout.Rings.Broad, StatePending)
	}
}

func TestPromoteCompletesActiveRingAndActivatesNext(t *testing.T) {
	rollout, err := Promote(NewRollout())
	if err != nil {
		t.Fatal(err)
	}

	if rollout.Rings.Canary != StateComplete {
		t.Fatalf("canary state = %q, want %q", rollout.Rings.Canary, StateComplete)
	}
	if rollout.Rings.Early != StateActive {
		t.Fatalf("early state = %q, want %q", rollout.Rings.Early, StateActive)
	}
	if rollout.Rings.Broad != StatePending {
		t.Fatalf("broad state = %q, want %q", rollout.Rings.Broad, StatePending)
	}
}

func TestPromoteAdvancesEarlyToBroad(t *testing.T) {
	rollout, err := Promote(NewRollout())
	if err != nil {
		t.Fatal(err)
	}
	rollout, err = Promote(rollout)
	if err != nil {
		t.Fatal(err)
	}

	if rollout.Rings != (RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateActive}) {
		t.Fatalf("rings = %+v, want canary and early complete with broad active", rollout.Rings)
	}
}

func TestPromoteCompletesBroad(t *testing.T) {
	rollout := NewRollout()
	for range []Ring{RingCanary, RingEarly, RingBroad} {
		var err error
		rollout, err = Promote(rollout)
		if err != nil {
			t.Fatal(err)
		}
	}

	if rollout.Rings != (RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateComplete}) {
		t.Fatalf("rings = %+v, want all complete", rollout.Rings)
	}
}

func TestHaltTerminatesEveryNonCompleteRing(t *testing.T) {
	rollout, err := Halt(NewRollout())
	if err != nil {
		t.Fatal(err)
	}

	if rollout.Rings != (RingStates{Canary: StateHalted, Early: StateHalted, Broad: StateHalted}) {
		t.Fatalf("rings = %+v, want all halted", rollout.Rings)
	}
}

func TestHaltIsIdempotentAndPreservesCompleteRings(t *testing.T) {
	rollout, err := Promote(NewRollout())
	if err != nil {
		t.Fatal(err)
	}
	rollout, err = Halt(rollout)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := Halt(rollout)
	if err != nil {
		t.Fatal(err)
	}

	want := RingStates{Canary: StateComplete, Early: StateHalted, Broad: StateHalted}
	if repeated.Rings != want {
		t.Fatalf("rings = %+v, want %+v", repeated.Rings, want)
	}
}

func TestAutomaticHaltRequiresStrictlyMoreThanThreshold(t *testing.T) {
	if AutomaticHaltRequired(9, 1, testLimits) {
		t.Fatal("threshold boundary halted")
	}
	if !AutomaticHaltRequired(17, 2, testLimits) {
		t.Fatal("ratio above threshold did not halt")
	}
}

func TestAutomaticHaltNeverTriggersWithZeroDenominator(t *testing.T) {
	if AutomaticHaltRequired(0, 0, testLimits) {
		t.Fatal("zero denominator halted")
	}
}

func TestPromoteFailsClosedWithoutOneConsistentActiveRing(t *testing.T) {
	tests := []Rollout{
		{Rings: RingStates{Canary: StateComplete, Early: StateComplete, Broad: StateComplete}},
		{Rings: RingStates{Canary: StateActive, Early: StateActive, Broad: StatePending}},
	}
	for _, rollout := range tests {
		if _, err := Promote(rollout); !errors.Is(err, ErrInvalidRollout) {
			t.Fatalf("Promote(%+v) error = %v, want %v", rollout.Rings, err, ErrInvalidRollout)
		}
	}
}
