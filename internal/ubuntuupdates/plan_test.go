package ubuntuupdates

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestComputePlanClosureResolvesTransitiveLinkedUpgrades(t *testing.T) {
	t.Parallel()
	updates := []protocol.UbuntuSecurityUpdateCandidateV1{
		{
			Name: "jq", Architecture: "amd64", Installed: "1.7.1-3build1", Candidate: "1.7.1-3ubuntu0.24.04.1",
			Component: "universe", SHA256: strings.Repeat("a", 64),
			Eligibility: protocol.UbuntuSecurityUpdateV1EligibilityEligible,
			PlanStatus:  protocol.UbuntuSecurityUpdateV1PlanStatusReady,
			RequiredUpgrades: []protocol.UbuntuSecurityUpdatePackageRefV1{
				{Name: "libjq1", Architecture: "amd64"},
			},
		},
		{
			Name: "libjq1", Architecture: "amd64", Installed: "1.7.1-3build1", Candidate: "1.7.1-3ubuntu0.24.04.1",
			Component: "universe", SHA256: strings.Repeat("b", 64),
			Eligibility: protocol.UbuntuSecurityUpdateV1EligibilityEligible,
			PlanStatus:  protocol.UbuntuSecurityUpdateV1PlanStatusReady,
			RequiredUpgrades: []protocol.UbuntuSecurityUpdatePackageRefV1{
				{Name: "libonig5", Architecture: "amd64"},
			},
		},
		{
			Name: "libonig5", Architecture: "amd64", Installed: "6.9.9-1build1", Candidate: "6.9.9-1ubuntu0.24.04.1",
			Component: "universe", SHA256: strings.Repeat("c", 64),
			Eligibility: protocol.UbuntuSecurityUpdateV1EligibilityEligible,
			PlanStatus:  protocol.UbuntuSecurityUpdateV1PlanStatusReady,
		},
		{
			Name: "held-pkg", Architecture: "amd64", Installed: "1.0", Candidate: "1.1",
			Component: "main", SHA256: strings.Repeat("d", 64),
			Eligibility: protocol.UbuntuSecurityUpdateV1EligibilityHeld,
			PlanStatus:  protocol.UbuntuSecurityUpdateV1PlanStatusHeld,
		},
	}

	all, requested, linked, err := ComputePlanClosure(updates, []PackageRef{{Name: "jq", Architecture: "amd64"}})
	if err != nil {
		t.Fatalf("ComputePlanClosure: %v", err)
	}
	if len(all) != 3 || len(requested) != 1 || len(linked) != 2 {
		t.Fatalf("counts = all:%d req:%d linked:%d, want 3/1/2", len(all), len(requested), len(linked))
	}
	if all[0].Name != "jq" || all[0].Selection != protocol.UbuntuSecurityUpdateV1SelectionRequested ||
		all[1].Name != "libjq1" || all[1].Selection != protocol.UbuntuSecurityUpdateV1SelectionLinked ||
		all[2].Name != "libonig5" || all[2].Selection != protocol.UbuntuSecurityUpdateV1SelectionLinked {
		t.Fatalf("unexpected closure: %+v", all)
	}

	// Exact set equality passes even if caller supplied requested before linked.
	reordered := []protocol.UbuntuSecurityUpdatePlanPackageV1{all[2], all[0], all[1]}
	if err := VerifyReviewedPackages(all, reordered); err != nil {
		t.Fatalf("VerifyReviewedPackages reordered: %v", err)
	}

	// Omitting a linked package must fail with ErrConflict (plan-drift).
	if err := VerifyReviewedPackages(all, all[:2]); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing linked package error = %v, want ErrConflict", err)
	}

	// Altering a candidate hash must fail with ErrConflict.
	tampered := append([]protocol.UbuntuSecurityUpdatePlanPackageV1(nil), all...)
	tampered[0].SHA256 = strings.Repeat("f", 64)
	if err := VerifyReviewedPackages(all, tampered); !errors.Is(err, ErrConflict) {
		t.Fatalf("tampered sha256 error = %v, want ErrConflict", err)
	}

	// Requesting a held package must fail with ErrConflict.
	if _, _, _, err := ComputePlanClosure(updates, []PackageRef{{Name: "held-pkg", Architecture: "amd64"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("held package error = %v, want ErrConflict", err)
	}
}
