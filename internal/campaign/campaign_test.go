package campaign

import (
	"errors"
	"reflect"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestResolveStagesUsesCumulativeCeilingBoundaries(t *testing.T) {
	t.Parallel()
	halt := protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints
	denominator := protocol.OperationCampaignV1StagedRatioBasisPointsDenominator
	got, err := ResolveStages(8, []uint64{halt, denominator})
	if err != nil {
		t.Fatal(err)
	}
	want := []Stage{
		{Number: 1, CumulativeBasisPoints: halt, StartTarget: 0, EndTarget: 1},
		{Number: 2, CumulativeBasisPoints: denominator, StartTarget: 1, EndTarget: 8},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stages = %#v, want %#v", got, want)
	}
}

func TestResolveStagesRejectsCollapsedPositiveStage(t *testing.T) {
	t.Parallel()
	halt := protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints
	denominator := protocol.OperationCampaignV1StagedRatioBasisPointsDenominator
	if _, err := ResolveStages(2, []uint64{halt, halt * 2, denominator}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("error = %v, want ErrInvalid", err)
	}
}

func TestResolveStagesRequiresClosedIncreasingBoundedPlan(t *testing.T) {
	t.Parallel()
	denominator := protocol.OperationCampaignV1StagedRatioBasisPointsDenominator
	half := denominator / 2
	tooManyStages := make([]uint64, protocol.OperationCampaignV1MaximumStages+1)
	for index := range tooManyStages {
		tooManyStages[index] = uint64(index+1) * denominator / uint64(len(tooManyStages))
	}
	for _, test := range []struct {
		name       string
		targets    uint64
		boundaries []uint64
	}{
		{name: "empty targets", boundaries: []uint64{denominator}},
		{name: "empty stages", targets: 1},
		{name: "zero boundary", targets: 1, boundaries: []uint64{0, denominator}},
		{name: "decreasing", targets: 10, boundaries: []uint64{half, half - 1, denominator}},
		{name: "not complete", targets: 10, boundaries: []uint64{half}},
		{name: "too many targets", targets: MaximumTargets() + 1, boundaries: []uint64{denominator}},
		{name: "too many stages", targets: uint64(len(tooManyStages)), boundaries: tooManyStages},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ResolveStages(test.targets, test.boundaries); !errors.Is(err, ErrInvalid) {
				t.Fatalf("error = %v, want ErrInvalid", err)
			}
		})
	}
}
