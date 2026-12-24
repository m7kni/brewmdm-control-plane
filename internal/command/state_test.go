package command

import "testing"

func TestTargetTransitionAllowsOnlyFrozenStateMachine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		from TargetState
		to   TargetState
		want bool
	}{
		{TargetQueued, TargetOffered, true},
		{TargetOffered, TargetAcknowledged, true},
		{TargetAcknowledged, TargetRunning, true},
		{TargetRunning, TargetSucceeded, true},
		{TargetRunning, TargetFailed, true},
		{TargetOffered, TargetQueued, true},
		{TargetQueued, TargetCancelled, true},
		{TargetAcknowledged, TargetExpired, true},
		{TargetRunning, TargetExpired, false},
		{TargetRunning, TargetCancelled, false},
		{TargetSucceeded, TargetFailed, false},
		{TargetQueued, TargetRunning, false},
	}
	for _, test := range tests {
		t.Run(string(test.from)+"-"+string(test.to), func(t *testing.T) {
			if got := validTargetTransition(test.from, test.to); got != test.want {
				t.Fatalf("validTargetTransition(%q, %q) = %v, want %v", test.from, test.to, got, test.want)
			}
		})
	}
}

func TestTerminalTargetStatesAreImmutable(t *testing.T) {
	t.Parallel()
	for _, state := range []TargetState{TargetCancelled, TargetExpired, TargetSucceeded, TargetFailed, TargetAuthorityRevoked} {
		for _, next := range []TargetState{TargetQueued, TargetOffered, TargetAcknowledged, TargetRunning, TargetCancelled, TargetExpired, TargetSucceeded, TargetFailed, TargetAuthorityRevoked} {
			if validTargetTransition(state, next) {
				t.Fatalf("terminal transition %q -> %q was accepted", state, next)
			}
		}
	}
}
