package pkgcatalogue_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// This pipeline is deliberately test-only. It accepts metadata fixtures, not
// applications or installers, and has no file, network or serving entry point.
type fixtureBundle struct {
	ID           string `json:"bundleId"`
	ShortVersion string `json:"shortVersion"`
	Version      string `json:"bundleVersion"`
}

type sourceFixtureSpec struct {
	size   int
	digest [sha256.Size]byte
	bundle fixtureBundle
	signer *flatpkgtest.Authority
}

type signedSourceFixture struct {
	body, signature string
}

type verifiedSourceFixture struct {
	body   string
	bundle fixtureBundle
}

// A string holds the exact signed bytes without exposing a mutable buffer.
// Length and digest are derived from these bytes at the admission handoff.
type signedFixturePackage string

var (
	errSourceFixtureMismatch = errors.New("source fixture does not match its expected bytes, bundle or signer")
	fixtureBundleID          = regexp.MustCompile(`^com\.example\.[a-z0-9]+(?:\.[a-z0-9]+)*$`)
	fixtureBundleVersion     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)
)

func verifySourceFixture(source signedSourceFixture, expected sourceFixtureSpec) (verifiedSourceFixture, error) {
	if expected.signer == nil || len(source.body) != expected.size || sha256.Sum256([]byte(source.body)) != expected.digest {
		return verifiedSourceFixture{}, errSourceFixtureMismatch
	}
	var bundle fixtureBundle
	if err := json.Unmarshal([]byte(source.body), &bundle); err != nil || bundle != expected.bundle ||
		!fixtureBundleID.MatchString(bundle.ID) || !fixtureBundleVersion.MatchString(bundle.ShortVersion) || !fixtureBundleVersion.MatchString(bundle.Version) {
		return verifiedSourceFixture{}, errSourceFixtureMismatch
	}
	// Allow only the canonical metadata document: no extra fields, duplicate
	// keys, or other data that would be carried into the fixture payload.
	canonical, err := json.Marshal(bundle)
	if err != nil || string(canonical) != source.body || expected.signer.VerifySourceFixture(source.body, []byte(source.signature)) != nil {
		return verifiedSourceFixture{}, errSourceFixtureMismatch
	}
	return verifiedSourceFixture{body: source.body, bundle: bundle}, nil
}

func packSourceFixture(source verifiedSourceFixture, installerID string, signer *flatpkgtest.Authority) (signedFixturePackage, error) {
	raw, _, err := signer.Build(flatpkgtest.Package{
		Identifier: installerID, Version: source.bundle.ShortVersion, Checksum: "sha256",
		BundleID: source.bundle.ID, ShortVersion: source.bundle.ShortVersion, BundleVersion: source.bundle.Version,
		Payload: []byte(source.body),
	})
	if err != nil {
		return "", err
	}
	return signedFixturePackage(raw), nil
}

// admitSourceFixture receives an existing synthetic item and authorised test
// session. Only AdmitRevision checks package trust or writes a revision.
func admitSourceFixture(ctx context.Context, service *pkgcatalogue.Service, session auth.Session, item uuid.UUID,
	source signedSourceFixture, expected sourceFixtureSpec, pack func(verifiedSourceFixture) (signedFixturePackage, error),
) (pkgcatalogue.Revision, bool, error) {
	verified, err := verifySourceFixture(source, expected)
	if err != nil {
		return pkgcatalogue.Revision{}, false, err
	}
	artifact, err := pack(verified)
	if err != nil {
		return pkgcatalogue.Revision{}, false, err
	}
	body := string(artifact)
	digest := sha256.Sum256([]byte(body))
	return service.AdmitRevision(ctx, session, item, strings.NewReader(body), int64(len(body)), &digest)
}
