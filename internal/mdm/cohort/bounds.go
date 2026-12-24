package cohort

import (
	"math"
	"time"
)

// The embedded authority parser already validates all values. These checked
// conversions keep length/SQL arithmetic safe even at a platform boundary.
func signedBound(value uint64) int64 {
	if value >= uint64(math.MaxInt64) {
		panic("invalid compiled cohort bound")
	}
	return int64(value)
}
func nativeBound(value uint64) int {
	if value >= uint64(^uint(0)>>1) {
		panic("invalid compiled cohort bound")
	}
	return int(value)
}

func secondsBound(value uint64) time.Duration {
	if value > uint64(math.MaxInt64/int64(time.Second)) {
		panic("invalid compiled cohort duration")
	}
	return time.Duration(value) * time.Second
}
