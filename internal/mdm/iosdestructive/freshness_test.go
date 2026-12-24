package iosdestructive

import (
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
)

func TestOSFactLimitsAreTheRuledValues(t *testing.T) {
	limits := Limits()
	if limits.FormatVersion != 1 || limits.MaximumAge() != 24*time.Hour || limits.RefreshWait() != 60*time.Second {
		t.Fatalf("protocol v1 limits: %+v", limits)
	}
}

func TestClassifyOSFactBoundaries(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	at := func(age time.Duration) *validationtarget.OSObservation {
		return &validationtarget.OSObservation{ObservedAt: now.Add(-age)}
	}
	for name, tc := range map[string]struct {
		observation *validationtarget.OSObservation
		want        OSFact
	}{
		"missing":           {nil, OSFactUnknown},
		"just observed":     {at(0), OSFactFresh},
		"at maximum age":    {at(24 * time.Hour), OSFactFresh},
		"just past maximum": {at(24*time.Hour + time.Nanosecond), OSFactStale},
		"future":            {at(-time.Nanosecond), OSFactFuture},
	} {
		if got := ClassifyOSFact(tc.observation, now); got != tc.want {
			t.Errorf("%s = %s, want %s", name, got, tc.want)
		}
	}
}

func TestUnprovenTargetRaisesOnlyLockAndEraseToTheirFloor(t *testing.T) {
	old := schema.Target{OS: "iOS", OSVersion: "3.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true, Supervised: true}
	if !errorIsCode(Eligible(CommandDeviceLock, old), CodeCommandUnavailable) {
		t.Fatal("fixture must be below the Lock floor")
	}
	for _, command := range []string{CommandDeviceLock, CommandEraseDevice} {
		for _, fact := range []OSFact{OSFactStale, OSFactFuture, OSFactUnknown} {
			raised, ok := unprovenCommandTarget(command, old, fact)
			if !ok || raised.OSVersion != "4.0" {
				t.Fatalf("%s %s = %+v %v", command, fact, raised, ok)
			}
		}
		if _, ok := unprovenCommandTarget(command, old, OSFactFresh); ok {
			t.Fatalf("a fresh fact must keep refusing %s", command)
		}
	}
	if _, ok := unprovenCommandTarget(CommandClearPasscode, old, OSFactStale); ok {
		t.Fatal("ClearPasscode is outside the ruling")
	}
	// A raised target must not unlock an option with a later floor.
	raised, _ := unprovenCommandTarget(CommandEraseDevice, old, OSFactStale)
	if err := validKey(CommandEraseDevice, "PreserveDataPlan", raised); !errorIsCode(err, CodeOptionUnavailable) {
		t.Fatalf("option on raised target: %v", err)
	}
}

func errorIsCode(err error, code Code) bool {
	return errors.Is(err, &Refusal{Code: code})
}
