package update

import (
	"bytes"
	"testing"
)

func TestResolveAssignmentReturnsTheActiveRingManifest(t *testing.T) {
	canary := SignedManifest("canary manifest")
	assignment, assigned, err := ResolveAssignment(AssignmentInput{
		Rollout:        NewRollout(),
		DeviceRing:     RingCanary,
		DeviceVariant:  VariantTest,
		ReleaseVariant: VariantTest,
		ReleaseVersion: "1.2.3",
		Manifests: RingManifests{
			Canary: canary,
			Early:  SignedManifest("early manifest"),
			Broad:  SignedManifest("broad manifest"),
		},
		Limits: testLimits,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !assigned {
		t.Fatal("active canary received no assignment")
	}
	if !bytes.Equal(assignment.Manifest, canary) {
		t.Fatalf("manifest = %q, want %q", assignment.Manifest, canary)
	}
	if assignment.PollAfterSeconds != testLimits.AssignmentPollIntervalFloorSeconds {
		t.Fatalf("poll after = %d, want %d", assignment.PollAfterSeconds, testLimits.AssignmentPollIntervalFloorSeconds)
	}
}

func TestResolveAssignmentNeverLeaksAnotherRingManifest(t *testing.T) {
	rollout, err := Promote(NewRollout())
	if err != nil {
		t.Fatal(err)
	}
	assignment, assigned, err := ResolveAssignment(AssignmentInput{
		Rollout:        rollout,
		DeviceRing:     RingEarly,
		DeviceVariant:  VariantTest,
		ReleaseVariant: VariantTest,
		ReleaseVersion: "1.2.3",
		Manifests: RingManifests{
			Canary: SignedManifest("canary manifest"),
			Early:  SignedManifest("early manifest"),
			Broad:  SignedManifest("broad manifest"),
		},
		Limits: testLimits,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !assigned || !bytes.Equal(assignment.Manifest, SignedManifest("early manifest")) {
		t.Fatalf("assignment = %+v assigned=%t, want only early manifest", assignment, assigned)
	}
}

func TestResolveAssignmentReturnsNoAssignmentWhenIneligible(t *testing.T) {
	halted, err := Halt(NewRollout())
	if err != nil {
		t.Fatal(err)
	}
	base := AssignmentInput{
		Rollout:        NewRollout(),
		DeviceRing:     RingCanary,
		DeviceVariant:  VariantTest,
		ReleaseVariant: VariantTest,
		ReleaseVersion: "1.2.3",
		Manifests:      RingManifests{Canary: SignedManifest("canary manifest")},
		Limits:         testLimits,
	}
	tests := []AssignmentInput{
		func() AssignmentInput { input := base; input.DeviceRing = RingEarly; return input }(),
		func() AssignmentInput { input := base; input.ReleaseVariant = VariantProduction; return input }(),
		func() AssignmentInput { input := base; input.CurrentVersion = input.ReleaseVersion; return input }(),
		func() AssignmentInput { input := base; input.Rollout = halted; return input }(),
		func() AssignmentInput {
			input := base
			input.UnresolvedAssignments = input.Limits.MaximumConcurrentStagingPerRing
			return input
		}(),
	}
	for _, input := range tests {
		assignment, assigned, err := ResolveAssignment(input)
		if err != nil {
			t.Fatal(err)
		}
		if assigned || assignment.Manifest != nil || assignment.PollAfterSeconds != 0 {
			t.Fatalf("ResolveAssignment(%+v) = %+v, %t; want no assignment", input, assignment, assigned)
		}
	}
}

func TestResolveAssignmentIsDeterministicForIdenticalInputs(t *testing.T) {
	input := AssignmentInput{
		Rollout:        NewRollout(),
		DeviceRing:     RingCanary,
		DeviceVariant:  VariantTest,
		ReleaseVariant: VariantTest,
		ReleaseVersion: "1.2.3",
		Manifests:      RingManifests{Canary: SignedManifest("canary manifest")},
		Limits:         testLimits,
	}
	first, firstAssigned, firstErr := ResolveAssignment(input)
	second, secondAssigned, secondErr := ResolveAssignment(input)
	if firstErr != nil || secondErr != nil || firstAssigned != secondAssigned || first.PollAfterSeconds != second.PollAfterSeconds || !bytes.Equal(first.Manifest, second.Manifest) {
		t.Fatalf("identical inputs produced different assignments: first=%+v/%t/%v second=%+v/%t/%v", first, firstAssigned, firstErr, second, secondAssigned, secondErr)
	}
}
