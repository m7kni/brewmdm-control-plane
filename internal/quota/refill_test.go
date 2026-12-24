package quota

import (
	"math"
	"testing"
	"time"
)

func TestBucketPolicyRejectsBurstBeyondDatabaseRepresentation(t *testing.T) {
	policy := BucketPolicy{Burst: uint64(math.MaxInt64) + 1, RefillEvery: time.Second}
	if validBucketPolicy(policy) {
		t.Fatal("validBucketPolicy() accepted a burst that cannot fit PostgreSQL bigint")
	}
}

func TestRefillClampsNearMaximumCapacityWithoutOverflow(t *testing.T) {
	now := time.Unix(1, 0).UTC()
	policy := BucketPolicy{Burst: math.MaxInt64, RefillEvery: time.Nanosecond}
	state := bucketState{
		available:  math.MaxInt64 - 1,
		refilledAt: now.Add(-time.Second),
	}

	got := refilled(policy, state, now)
	if got.available != math.MaxInt64 || !got.refilledAt.Equal(now) {
		t.Fatalf("refilled maximum state = %#v", got)
	}
}

func TestRefillClampsCorruptStoredStateBeforeArithmetic(t *testing.T) {
	now := time.Unix(1, 0).UTC()
	policy := BucketPolicy{Burst: 1, RefillEvery: time.Nanosecond}
	state := bucketState{available: math.MaxInt64, refilledAt: now.Add(-time.Second)}

	got := refilled(policy, state, now)
	if got.available != 1 {
		t.Fatalf("clamped state available = %d", got.available)
	}
}
