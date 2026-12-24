package aaprelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestVerifyPinnedInstallerRequiresBothExactBytesAndSignedIdentity(t *testing.T) {
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{CriticalMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	// Give the app and the component different identifiers and three distinct
	// version strings, as in the upstream product archive. Carry no executable.
	const version, build = "8.2.0", "51"
	pkg := flatpkgtest.Default()
	pkg.Identifier, pkg.BundleID = "com.example.fixture.pkg", "com.example.fixture"
	pkg.Version, pkg.ShortVersion, pkg.BundleVersion = version+"."+build, version, build
	pkg.Product, pkg.RepeatNames, pkg.PkgbuildLayout, pkg.GzipPackageInfo = true, true, true, true
	pkg.Payload = []byte("inert fixture")
	raw, _, err := authority.Build(pkg)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	pin := Release{
		Version: version, Build: build, Size: int64(len(raw)), SHA256: hex.EncodeToString(digest[:]),
		PublisherTeam: flatpkgtest.DefaultTeam, InstallerIdentifier: "com.example.fixture.pkg",
		BundleIdentifier: "com.example.fixture",
	}
	now := time.Now()
	verdict, err := verify(bytes.NewReader(raw), pin, authority.Policy(), now)
	if err != nil || verdict.InstallerVersion != version+"."+build || verdict.TargetBundleIdentifier != "com.example.fixture" || verdict.TargetVersion != build {
		t.Fatalf("signed product archive: verdict=%+v error=%v", verdict, err)
	}

	if _, err := verify(bytes.NewReader(raw), pin, authority.Policy("EXAMPLE002"), now); flatpkg.ReasonOf(err) != flatpkg.ReasonPublisher {
		t.Fatalf("untrusted publisher with matching bytes = %v, want a publisher refusal", err)
	}
	for _, test := range []struct {
		name string
		edit func(*Release)
	}{
		{"wrong installer", func(p *Release) { p.InstallerIdentifier = "com.example.other.pkg" }},
		{"wrong release", func(p *Release) { p.Version = "8.2.1" }},
		{"wrong app build", func(p *Release) { p.Build = "52" }},
		{"wrong digest", func(p *Release) { p.SHA256 = strings.Repeat("0", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrong := pin
			test.edit(&wrong)
			if _, err := verify(bytes.NewReader(raw), wrong, authority.Policy(), now); !errors.Is(err, ErrMismatch) {
				t.Fatalf("verification = %v, want release mismatch", err)
			}
		})
	}
	if _, err := verify(bytes.NewReader(append(bytes.Clone(raw), 0)), pin, authority.Policy(), now); !errors.Is(err, ErrMismatch) {
		t.Fatalf("installer with appended bytes = %v, want release mismatch", err)
	}
}
