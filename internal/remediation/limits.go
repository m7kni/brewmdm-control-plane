package remediation

import (
	"math"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// limits are the policy bounds of api/remediation-limits.v1.json. The embedded
// file is checked by its own reader and tests; one that does not parse stops
// the process here.
var limits = func() adminapi.RemediationLimits {
	out, err := adminapi.RemediationLimitsV1()
	if err != nil {
		panic("remediation: " + err.Error())
	}
	return out
}()

// Limits are the bounds every saved policy is held to.
func Limits() adminapi.RemediationLimits { return limits }

func validDuration(seconds int64) bool {
	return seconds >= limits.DurationMinimumSeconds && seconds <= limits.DurationMaximumSeconds
}

func validWaveLimit(limit int64) bool {
	return limit >= limits.WaveLimitMinimum && limit <= limits.WaveLimitMaximum
}

func validConfidence(confidence float64) bool {
	return confidence > float64(limits.ConfidencePercentExclusiveMinimum)/100 && confidence <= float64(limits.ConfidencePercentMaximum)/100
}

// signed narrows a request integer; one past int64 is past every bound too.
func signed(value uint64) (int64, bool) {
	if value > math.MaxInt64 {
		return 0, false
	}
	return int64(value), true
}
