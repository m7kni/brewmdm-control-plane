package flatpkg_test

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// A policy's intermediates complete a chain the package left short, as
// macOS's own intermediates do, but are never anchors: with the root absent
// from Roots the same package is untrusted, even when the intermediates pool
// holds the root.
func TestPolicyIntermediatesCompleteAChainButNeverAnchorIt(t *testing.T) {
	a := defaultAuthority(t)
	p := flatpkgtest.Default()
	p.OmitChainIntermediate = true
	raw, _, err := a.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(policy flatpkg.TrustPolicy) string {
		_, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), policy, shortTarget, time.Now())
		if err != nil && flatpkg.ReasonOf(err) == "" {
			t.Fatal(err)
		}
		return flatpkg.ReasonOf(err)
	}
	policy := a.Policy()
	if reason := verify(policy); reason != flatpkg.ReasonTrust {
		t.Fatalf("short chain without policy intermediates: reason %q, want trust", reason)
	}
	policy.Intermediates = x509.NewCertPool()
	policy.Intermediates.AddCert(a.Intermediate)
	if reason := verify(policy); reason != "" {
		t.Fatalf("short chain with the policy's intermediate: reason %q, want a verdict", reason)
	}
	policy.Roots = x509.NewCertPool()
	policy.Intermediates.AddCert(a.Root)
	if reason := verify(policy); reason != flatpkg.ReasonTrust {
		t.Fatalf("intermediates without a root: reason %q, want trust", reason)
	}
}
