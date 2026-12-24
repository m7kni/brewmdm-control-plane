package apitoken

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func admissionTestService(requests int) *Service {
	rate := RateLimit{Requests: requests, Window: time.Minute}
	return &Service{boundary: fixedWindowLimiter{rate: rate}, malformedBoundary: fixedWindowLimiter{rate: rate}}
}

func wellFormedPresentation(seed byte) string {
	raw := make([]byte, 32)
	raw[0] = seed
	return bearerPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func indexedDigest(index int) [sha256.Size]byte {
	return sha256.Sum256(fmt.Appendf(nil, "digest-%d", index))
}

func TestRecentlyResolvedSetIsBoundedAndAges(t *testing.T) {
	start := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	var set recentlyResolved
	for index := range recentlyResolvedCapacity + 10 {
		set.record(indexedDigest(index), start.Add(time.Duration(index)*time.Millisecond))
		if len(set.at) > recentlyResolvedCapacity {
			t.Fatalf("set grew to %d, capacity %d", len(set.at), recentlyResolvedCapacity)
		}
	}
	now := start.Add(time.Second)
	if set.contains(indexedDigest(0), now) {
		t.Fatal("oldest entry survived capacity eviction")
	}
	newest := indexedDigest(recentlyResolvedCapacity + 9)
	if !set.contains(newest, now) {
		t.Fatal("newest entry was evicted")
	}
	expiry := start.Add(time.Duration(recentlyResolvedCapacity+9)*time.Millisecond + recentlyResolvedAge)
	if !set.contains(newest, expiry.Add(-time.Nanosecond)) {
		t.Fatal("entry expired before its age")
	}
	if set.contains(newest, expiry) {
		t.Fatal("entry admitted at its age")
	}
	set.record(indexedDigest(1), expiry.Add(time.Hour))
	if len(set.at) != 1 {
		t.Fatalf("insert kept %d aged entries, want only the new one", len(set.at))
	}
}

func TestSettleChargesRefusalsAndRecordsOnlyAuthorisedUse(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		err         error
		wantCharged int
		wantRecent  bool
	}{
		"authorised":    {nil, 0, true},
		"unauthorised":  {ErrUnauthorized, 1, false},
		"forbidden":     {ErrForbidden, 1, false},
		"unavailable":   {ErrUnavailable, 0, true},
		"busy":          {ErrBusy, 0, true},
		"token limited": {&RateLimitedError{RetryAfter: 1}, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			service := admissionTestService(10)
			admission := presentationAdmission{digest: indexedDigest(1)}
			service.recent.record(admission.digest, now)
			service.settle(admission, test.err, now)
			if service.boundary.requests != test.wantCharged {
				t.Fatalf("charged %d, want %d", service.boundary.requests, test.wantCharged)
			}
			if got := service.recent.contains(admission.digest, now); got != test.wantRecent {
				t.Fatalf("recent=%v, want %v", got, test.wantRecent)
			}
		})
	}
}

func TestAdmitRefusesExhaustedWindowUnlessRecentlyResolved(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	service := admissionTestService(1)
	recent, cold := wellFormedPresentation(1), wellFormedPresentation(2)
	admission, err := service.admit(context.Background(), recent, now)
	if err != nil {
		t.Fatal(err)
	}
	service.settle(admission, nil, now)
	if err := service.boundary.consume(now); err != nil {
		t.Fatal(err)
	}
	if _, err := service.admit(context.Background(), recent, now.Add(time.Second)); err != nil {
		t.Fatalf("recent digest while exhausted: %v", err)
	}
	var limited *RateLimitedError
	if _, err := service.admit(context.Background(), cold, now.Add(time.Second)); !errors.As(err, &limited) || limited.RetryAfter != 60 {
		t.Fatalf("cold digest while exhausted: %#v", err)
	}
	if service.boundary.requests != 1 {
		t.Fatalf("admission consumed the window: %d", service.boundary.requests)
	}
}

func TestMalformedPresentationIsChargedAndLimited(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	service := admissionTestService(1)
	if _, err := service.admit(context.Background(), "not-a-token", now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("first malformed: %v", err)
	}
	if _, err := service.admit(context.Background(), "not-a-token", now); !errors.As(err, new(*RateLimitedError)) {
		t.Fatalf("second malformed: %v", err)
	}
	source := WithTrustedSource(context.Background(), netip.MustParseAddr("203.0.113.7"))
	if _, err := service.admit(source, "not-a-token", now); !errors.As(err, new(*RateLimitedError)) {
		t.Fatalf("trusted source past the shared malformed window: %v", err)
	}
}

func TestOneSourceCannotDrainTheSharedWindow(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	service := admissionTestService(10) // Each source holds two units.
	first := WithTrustedSource(context.Background(), netip.MustParseAddr("203.0.113.7"))
	other := WithTrustedSource(context.Background(), netip.MustParseAddr("203.0.113.8"))
	refused := wellFormedPresentation(9)
	for range 2 {
		if _, err := service.admit(first, "junk", now); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("malformed within source share: %v", err)
		}
		admission, err := service.admit(first, refused, now)
		if err != nil {
			t.Fatalf("well-formed within source share: %v", err)
		}
		service.settle(admission, ErrUnauthorized, now)
	}
	for range 20 {
		if _, err := service.admit(first, "junk", now); !errors.As(err, new(*RateLimitedError)) {
			t.Fatalf("malformed past source share: %v", err)
		}
		if _, err := service.admit(first, refused, now); !errors.As(err, new(*RateLimitedError)) {
			t.Fatalf("well-formed past source share: %v", err)
		}
	}
	if service.boundary.requests != 2 || service.malformedBoundary.requests != 2 {
		t.Fatalf("one source spent %d lookup units and %d malformed units, want two of each", service.boundary.requests, service.malformedBoundary.requests)
	}
	if _, err := service.admit(other, wellFormedPresentation(3), now); err != nil {
		t.Fatalf("other source refused: %v", err)
	}
}

func TestSourceKeysGroupIPv6AndStayBounded(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	service := admissionTestService(5) // Each source holds one unit.
	first := WithTrustedSource(context.Background(), netip.MustParseAddr("2001:db8:1:1::1"))
	sameSubnet := WithTrustedSource(context.Background(), netip.MustParseAddr("2001:db8:1:1::2"))
	if _, err := service.admit(first, "junk", now); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if _, err := service.admit(sameSubnet, "junk", now); !errors.As(err, new(*RateLimitedError)) {
		t.Fatalf("same /64 was a new bucket: %v", err)
	}
	mapped := WithTrustedSource(context.Background(), netip.MustParseAddr("::ffff:203.0.113.9"))
	plain := WithTrustedSource(context.Background(), netip.MustParseAddr("203.0.113.9"))
	if mapped.Value(trustedSourceKey{}) != plain.Value(trustedSourceKey{}) {
		t.Fatal("mapped IPv4 did not share the IPv4 bucket")
	}
	var limiter sourceLimiter
	rate := RateLimit{Requests: 1, Window: time.Minute}
	for index := range sourceBucketCapacity + 50 {
		address := netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
		if err := limiter.consume(netip.PrefixFrom(address, 32), rate, now); err != nil {
			t.Fatal(err)
		}
		if len(limiter.buckets) > sourceBucketCapacity {
			t.Fatalf("source state grew to %d", len(limiter.buckets))
		}
	}
}

func TestUnsettledAdmissionsHoldSharedCapacity(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	service := admissionTestService(3)
	var held []presentationAdmission
	for seed := range byte(3) {
		admission, err := service.admit(context.Background(), wellFormedPresentation(seed+1), now)
		if err != nil {
			t.Fatalf("admission %d within capacity: %v", seed, err)
		}
		held = append(held, admission)
	}
	var limited *RateLimitedError
	if _, err := service.admit(context.Background(), wellFormedPresentation(9), now); !errors.As(err, &limited) {
		t.Fatalf("burst past capacity before any lookup settled: %v", err)
	}
	if service.boundary.requests != 0 || service.boundary.inflight != 3 {
		t.Fatalf("requests=%d inflight=%d, want 0 and 3", service.boundary.requests, service.boundary.inflight)
	}
	service.settle(held[0], nil, now) // An authorised use frees its reservation without spending the window.
	if _, err := service.admit(context.Background(), wellFormedPresentation(9), now); err != nil {
		t.Fatalf("capacity not released by an authorised use: %v", err)
	}
	service.settle(held[1], ErrUnauthorized, now) // A refusal frees the reservation and is charged.
	if service.boundary.requests != 1 || service.boundary.inflight != 2 {
		t.Fatalf("requests=%d inflight=%d, want 1 and 2", service.boundary.requests, service.boundary.inflight)
	}
}

func TestUnsettledAdmissionsHoldSourceCapacity(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	service := admissionTestService(10) // Each source holds two units.
	flooding := WithTrustedSource(context.Background(), netip.MustParseAddr("203.0.113.7"))
	other := WithTrustedSource(context.Background(), netip.MustParseAddr("203.0.113.8"))
	var held []presentationAdmission
	for seed := range byte(2) {
		admission, err := service.admit(flooding, wellFormedPresentation(seed+1), now)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, admission)
	}
	if _, err := service.admit(flooding, wellFormedPresentation(9), now); !errors.As(err, new(*RateLimitedError)) {
		t.Fatalf("source burst past its share before settle: %v", err)
	}
	if service.boundary.inflight != 2 {
		t.Fatalf("refused source admission left a shared reservation: %d", service.boundary.inflight)
	}
	if _, err := service.admit(other, wellFormedPresentation(8), now); err != nil {
		t.Fatalf("other source refused: %v", err)
	}
	service.settle(held[0], nil, now)
	if _, err := service.admit(flooding, wellFormedPresentation(9), now); err != nil {
		t.Fatalf("source capacity not released: %v", err)
	}
}

func TestConcurrentAdmissionsNeverExceedCapacity(t *testing.T) {
	now := time.Date(2026, time.November, 23, 1, 0, 0, 0, time.UTC)
	const capacity, callers = 5, 200
	service := admissionTestService(capacity)
	var admitted atomic.Int32
	var wait sync.WaitGroup
	for caller := range uint32(callers) {
		wait.Add(1)
		go func() {
			defer wait.Done()
			raw := make([]byte, 32)
			binary.LittleEndian.PutUint32(raw, caller)
			presentation := bearerPrefix + base64.RawURLEncoding.EncodeToString(raw)
			if _, err := service.admit(context.Background(), presentation, now); err == nil {
				admitted.Add(1)
			}
		}()
	}
	wait.Wait()
	if got := admitted.Load(); got != capacity {
		t.Fatalf("%d concurrent unresolved lookups admitted, want exactly %d", got, capacity)
	}
}
