package machineinfo

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestPolicyIDConfigurationOnly(t *testing.T) {
	var absent *Verifier
	if absent.PolicyID() != "" || (&Verifier{}).PolicyID() != "" {
		t.Fatal("nil/zero verifier reported configured policy")
	}
	v, err := NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	// No uploaded token, DB or key/resource preparation is involved. A panic
	// clock proves the metadata getter never probes current-time usability.
	v.now = func() time.Time { panic("metadata called clock") }
	if got := v.PolicyID(); got != policyID {
		t.Fatalf("configured factory policy: got %q, want existing policy %q", got, policyID)
	}
	copyVerifier := *v
	if copyVerifier.PolicyID() != policyID {
		t.Fatal("configuration copy lost policy metadata")
	}
	calls := 0
	v.now = func() time.Time { calls++; return time.Time{} }
	if v.PolicyID() != policyID || calls != 0 {
		t.Fatal("metadata depends on clock/currentness")
	}
	for _, tc := range []struct {
		name  string
		alter func(*Verifier)
	}{
		{"uninitialized", func(v *Verifier) { v.now = nil }},
		{"missing-root", func(v *Verifier) { v.rootDER = nil }},
		{"mismatched-anchor", func(v *Verifier) { v.anchor[0] ^= 1 }},
		{"foreign-public-root", func(v *Verifier) {
			v.rootDER = []byte("not the pinned public root")
			v.anchor = sha256.Sum256(v.rootDER)
		}},
		{"missing-limits", func(v *Verifier) { v.limits = budgets{} }},
		{"altered-policy-budget", func(v *Verifier) { v.limits.SerialBytes++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := *v
			tc.alter(&bad)
			if bad.PolicyID() != "" {
				t.Fatal("invalid public configuration reported policy")
			}
		})
	}
}

func TestPolicyIDDoesNotReplaceClaimOwner(t *testing.T) {
	// Existing synthetic crypto fixture exercises the unchanged real owner
	// boundary; it is deliberately not admitted as production configuration.
	v, leaf, key, _, _ := testSetup(t)
	raw := makeCMS(t, fixtureXML, leaf, key, nil, crypto.SHA256, testOIDSHA256, testOIDECDSA)
	claims, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Recheck(context.Background(), claims); err != nil {
		t.Fatal(err)
	}
	copyVerifier := *v
	if v.PolicyID() != "" || copyVerifier.PolicyID() != "" {
		t.Fatal("synthetic fixture promoted to pinned public configuration")
	}
	if err = copyVerifier.Recheck(context.Background(), claims); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("copy became claim owner: %v", err)
	}
	v.now = func() time.Time { return fixtureTime.Add(2 * time.Hour) }
	if err = v.Recheck(context.Background(), claims); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("operation-time expiry changed: %v", err)
	}
}
