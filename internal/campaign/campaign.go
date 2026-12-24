// Package campaign owns the server-side aggregate above bounded operations.
package campaign

import (
	"errors"
	"math/bits"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrForbidden   = errors.New("operation campaign authority is unavailable")
	ErrNotFound    = errors.New("operation campaign is unavailable")
	ErrInvalid     = errors.New("operation campaign input is invalid")
	ErrConflict    = errors.New("operation campaign conflicts")
	ErrUnavailable = errors.New("operation campaign store is unavailable")
)

// targetResponseBytes is more than one device takes in a campaign response, as a
// target with the ordinal and stage at their longest or as one left out. The
// rest covers what else is in it.
const targetResponseBytes = 128

var responseLimits, responseLimitsErr = adminapi.LimitsV1()

// MaximumTargets is how many devices one campaign may have, those of its group
// that it leaves out included: as many as one response can list. A campaign sends its devices work in child operations, so
// the bound of one operation does not limit it.
func MaximumTargets() uint64 {
	if responseLimitsErr != nil {
		return 0
	}
	return responseLimits.ResponseBytes / targetResponseBytes
}

// Stage is one frozen half-open range in the sorted target snapshot.
type Stage struct {
	Number                uint64
	CumulativeBasisPoints uint64
	StartTarget           uint64
	EndTarget             uint64
}

// TerminalCounts contains only states used by automatic-halt evaluation.
// Cancelled is retained explicitly to prove it is excluded from the ratio.
type TerminalCounts struct {
	Succeeded, Failed, Expired, AuthorityRevoked, Cancelled uint64
}

func ResolveStages(targetCount uint64, cumulativeBasisPoints []uint64) ([]Stage, error) {
	denominator := protocol.OperationCampaignV1StagedRatioBasisPointsDenominator
	if targetCount == 0 || targetCount > MaximumTargets() ||
		len(cumulativeBasisPoints) == 0 || uint64(len(cumulativeBasisPoints)) > protocol.OperationCampaignV1MaximumStages {
		return nil, ErrInvalid
	}
	result := make([]Stage, 0, len(cumulativeBasisPoints))
	var priorBasisPoints, priorTarget uint64
	for index, boundary := range cumulativeBasisPoints {
		if boundary <= priorBasisPoints || boundary > denominator {
			return nil, ErrInvalid
		}
		productHigh, productLow := bits.Mul64(targetCount, boundary)
		if productHigh != 0 {
			return nil, ErrInvalid
		}
		end := productLow / denominator
		if productLow%denominator != 0 {
			end++
		}
		if end <= priorTarget {
			return nil, ErrInvalid
		}
		result = append(result, Stage{
			Number: uint64(index) + 1, CumulativeBasisPoints: boundary,
			StartTarget: priorTarget, EndTarget: end,
		})
		priorBasisPoints, priorTarget = boundary, end
	}
	if priorBasisPoints != denominator || priorTarget != targetCount {
		return nil, ErrInvalid
	}
	return result, nil
}

func ShouldAutomaticallyHalt(counts TerminalCounts) bool {
	values := [...]uint64{counts.Succeeded, counts.Failed, counts.Expired, counts.AuthorityRevoked, counts.Cancelled}
	var all uint64
	for _, value := range values {
		if value > MaximumTargets() || all > MaximumTargets()-value {
			return false
		}
		all += value
	}
	failures := counts.Failed + counts.Expired + counts.AuthorityRevoked
	eligible := counts.Succeeded + failures
	if eligible == 0 {
		return false
	}
	return failures*protocol.OperationCampaignV1StagedRatioBasisPointsDenominator >=
		eligible*protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints
}
