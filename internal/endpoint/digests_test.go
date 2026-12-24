package endpoint_test

import (
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func TestAuthorityValueDomainsAreDistinctTypes(t *testing.T) {
	values := []any{endpoint.LocatorDigest{}, endpoint.ClaimSecretDigest{}, endpoint.IdempotencyDigest{}, endpoint.RequestFingerprint{}, endpoint.ChallengeDigest{}, endpoint.BodyDigest{}, endpoint.KeyFingerprint{}, endpoint.PublicKey{}, endpoint.SessionTokenDigest{}}
	seen := map[reflect.Type]struct{}{}
	for _, value := range values {
		typeOf := reflect.TypeOf(value)
		if _, exists := seen[typeOf]; exists {
			t.Fatalf("authority domain type reused: %v", typeOf)
		}
		seen[typeOf] = struct{}{}
	}
}
