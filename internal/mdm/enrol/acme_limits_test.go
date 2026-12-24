package enrol

import (
	"crypto/rsa"
	"math/big"
	"os"
	"regexp"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

// The acceptance bounds must come from acme-issuer-limits.v1.json, even
// when a literal would give the same runtime behaviour.
func TestACMEIngressBoundsComeFromTheLimitsAuthority(t *testing.T) {
	for _, source := range []struct {
		path     string
		bindings []string
	}{
		{"acme_server.go", []string{
			`MaxBytesReader\(\s*nil\s*,\s*r\.Body\s*,\s*acmeIngressLimits\.RequestBytes\s*\)`,
			`acmeIngressLimits\.rsaAccountKeyTooSmall\(k\)`,
			`len\(req\.Identifiers\[0\]\.Value\)\s*!=\s*acmeIngressLimits\.PermanentIdentifierBytes`,
			"make_interval\\(mins => \\$2\\)\\)`\\s*,\\s*digest\\[:\\]\\s*,\\s*acmeIngressLimits\\.NonceLifetimeMinutes\\)",
		}},
		{"acme_attestation.go", []string{
			`MaxNestedLevels:\s*acmeIngressLimits\.CBORMaxNestedLevels\s*,`,
			`MaxArrayElements:\s*acmeIngressLimits\.CBORMaxArrayElements\s*,`,
			`MaxMapPairs:\s*acmeIngressLimits\.CBORMaxMapPairs\s*,`,
			`len\(obj\.Statement\.Chain\)\s*<\s*acmeIngressLimits\.AttestationMinChainCertificates`,
		}},
	} {
		raw, err := os.ReadFile(source.path) // #nosec G304 G122 -- fixed package source paths.
		if err != nil {
			t.Fatal(err)
		}
		for _, binding := range source.bindings {
			if !regexp.MustCompile(binding).Match(raw) {
				t.Errorf("%s: ACME bound must come from acme-issuer-limits.v1.json (missing binding %s)", source.path, binding)
			}
		}
	}
}

// The two limits files state the narrowest RSA key separately. They must agree.
func TestACMERSAAccountMinimumMatchesSuppliedKeys(t *testing.T) {
	if got, want := acmeIngressLimits.RSAAccountMinBits, suppliedkey.MinimumRSABits(); got != want {
		t.Errorf("rsaAccountMinBits = %d in acme-issuer-limits.v1.json, but rsaMinBits = %d in supplied-key-limits.v1.json", got, want)
	}
}

func TestACMERSAAccountKeyMinimum(t *testing.T) {
	for _, tc := range []struct {
		name        string
		floor, bits int
		wantRefused bool
	}{
		{"below", 2048, 2047, true},
		{"at", 2048, 2048, false},
		{"above", 2048, 2049, false},
		{"higher fixture floor", 2049, 2048, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := acmeIssuerLimits{RSAAccountMinBits: tc.floor}
			// Only modulus width matters here. This is not a usable key.
			modulus := new(big.Int).SetBit(new(big.Int), tc.bits-1, 1)
			if got := limits.rsaAccountKeyTooSmall(&rsa.PublicKey{N: modulus}); got != tc.wantRefused {
				t.Errorf("%d-bit modulus at a %d-bit floor: refused = %t, want %t", tc.bits, tc.floor, got, tc.wantRefused)
			}
		})
	}
}
