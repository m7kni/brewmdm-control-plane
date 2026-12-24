package appletrust_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/appletrust"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

var developerIDIntermediateMarker = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 6}

// The built-in policy is Apple Root CA alone as the anchor, with both
// Developer ID intermediates, each matching its pinned fingerprint.
func TestBuiltInPolicyAnchorsOnAppleRootCAWithBothDeveloperIDIntermediates(t *testing.T) {
	policy, err := appletrust.Policy(map[string]bool{"ABCDE12345": true})
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Usable() || policy.Version != appletrust.PolicyVersion {
		t.Fatalf("policy unusable: %+v", policy)
	}
	root, err := x509.ParseCertificate(appletrust.Root().DER)
	if err != nil {
		t.Fatal(err)
	}
	// Its own self-signature is SHA-1, which Go never checks on an anchor.
	if root.Subject.CommonName != "Apple Root CA" || !root.IsCA || root.Subject.String() != root.Issuer.String() {
		t.Fatalf("root is not the self-signed Apple Root CA: %s", root.Subject)
	}
	intermediates := appletrust.Intermediates()
	if len(intermediates) != 2 {
		t.Fatalf("intermediates = %d, want 2", len(intermediates))
	}
	for _, anchor := range intermediates {
		certificate, err := x509.ParseCertificate(anchor.DER)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(certificate.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(developerIDIntermediateMarker) }) {
			t.Fatalf("%s lacks the Developer ID intermediate marker", anchor.Name)
		}
		// It chains to the pinned root and to nothing else in the policy.
		if _, err := certificate.Verify(x509.VerifyOptions{Roots: policy.Roots, CurrentTime: certificate.NotBefore.Add(time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Fatalf("%s does not chain to Apple Root CA: %v", anchor.Name, err)
		}
		if _, err := certificate.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), CurrentTime: certificate.NotBefore.Add(time.Hour)}); err == nil {
			t.Fatalf("%s verified with no roots", anchor.Name)
		}
	}
}

// A package signed by any other authority is refused under the built-in
// policy as untrusted, even when its team is approved: the embedded anchors
// are the only ones.
func TestBuiltInPolicyRefusesAPackageFromAnotherAuthority(t *testing.T) {
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := authority.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	team := authority.Team
	target := flatpkg.Target{BundleIdentifier: "com.example.tool", VersionField: flatpkg.ShortVersionField}
	policy, err := appletrust.Policy(map[string]bool{team: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), policy, target, time.Now())
	if reason := flatpkg.ReasonOf(err); reason != flatpkg.ReasonTrust {
		t.Fatalf("verify under the built-in policy = %v (reason %q), want a trust refusal", err, reason)
	}
	// The same bytes verify under the authority's own policy, so the refusal
	// above is the anchors, not a malformed fixture.
	if _, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), authority.Policy(team), target, time.Now()); err != nil {
		t.Fatalf("fixture does not verify under its own authority: %v", err)
	}
}
