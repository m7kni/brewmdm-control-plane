package vettedcommand

import (
	"errors"
	"testing"
)

func TestComparePreservesUnreachableSeparateFromFailed(t *testing.T) {
	t.Parallel()
	status := uint64(1)
	failed := Result{EndpointID: "endpoint", Outcome: Failed, ExitStatus: &status}
	unreachable := Result{EndpointID: "endpoint", Outcome: Unreachable}
	change, err := Compare(&failed, unreachable)
	if err != nil || change != Changed {
		t.Fatalf("comparison = %q, %v", change, err)
	}
}

func TestSweepRejectsZeroBatchWithoutDatabaseWork(t *testing.T) {
	t.Parallel()
	if _, err := (&Service{}).SweepResults(t.Context(), 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SweepResults zero batch = %v, want ErrInvalid", err)
	}
}
