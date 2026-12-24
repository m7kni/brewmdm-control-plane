//go:build brewmdm_ade_fixture

package machineinfo

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"sync"
	"testing"
	"time"
)

// FixtureClockVariable moves a fixture verifier's clock. Empty means the real
// clock; otherwise it is an RFC 3339 instant.
const FixtureClockVariable = "BREWMDM_ADE_FIXTURE_VERIFY_AT"

// fixtureAnchors holds the synthetic anchors NewFixtureVerifier admitted in
// this test binary, so PolicyID reports the policy for them as it does for
// Apple's pinned anchor and the ADE bridge and issuer accept the verifier.
var fixtureAnchors sync.Map

// NewFixtureVerifier is the test-only seam the brewmdm_ade_fixture suites use
// to verify synthetic MachineInfo: a Verifier that trusts one synthetic root
// and reads its clock from FixtureClockVariable. Everything after
// construction, PolicyID included, is the production code.
//
// It cannot widen production trust. It exists only in a build with the
// brewmdm_ade_fixture tag, which no production build sets (fixture_absent.go
// takes its place there); it refuses outside a test binary; and it refuses
// Apple's pinned root, so it can never pair the real anchor with a movable
// clock. A fixture verifier's claims carry the synthetic anchor digest and are
// rejected by every other verifier.
func NewFixtureVerifier(rootPEM []byte) (*Verifier, error) {
	if !testing.Testing() {
		return nil, ErrUnavailable
	}
	b, rest := pem.Decode(rootPEM)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(b.Bytes)
	if hex.EncodeToString(digest[:]) == anchorPin {
		return nil, ErrUnavailable
	}
	root, e := x509.ParseCertificate(b.Bytes)
	if e != nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 || !bytes.Equal(root.RawSubject, root.RawIssuer) {
		return nil, ErrUnavailable
	}
	l, e := loadLimits()
	if e != nil {
		return nil, e
	}
	fixtureAnchors.Store(digest, true)
	return &Verifier{rootDER: bytes.Clone(root.Raw), anchor: digest, limits: l, now: fixtureNow}, nil
}

// fixtureAnchor reports whether NewFixtureVerifier admitted anchor in this
// test binary.
func fixtureAnchor(anchor [32]byte) bool {
	if !testing.Testing() {
		return false
	}
	_, ok := fixtureAnchors.Load(anchor)
	return ok
}

func fixtureNow() time.Time {
	raw := os.Getenv(FixtureClockVariable)
	if raw == "" {
		return time.Now()
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		panic("machineinfo: " + FixtureClockVariable + " is not an RFC 3339 instant")
	}
	return at
}
