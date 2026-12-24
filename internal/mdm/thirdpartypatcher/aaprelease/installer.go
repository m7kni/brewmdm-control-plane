// Package aaprelease qualifies the upstream App Auto-Patch installer without
// fetching, storing or executing it. A release pin is not rollout authority.
package aaprelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/appletrust"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
)

// Release records the identity of one immutable upstream installer. The
// PackageInfo installer identifier is not the installed application's bundle ID.
type Release struct {
	Version             string
	Build               string
	PackageURL          string
	Size                int64
	SHA256              string
	PublisherTeam       string
	InstallerIdentifier string
	BundleIdentifier    string
}

// Pinned returns the reviewed 4.x release from the versioned upstream package
// manifest. The installer and app identities come from the signed archive's
// PackageInfo, not the manifest's bundle-identifier, which names the installer.
func Pinned() Release {
	return Release{
		Version: "4.1.0", Build: "160",
		PackageURL: "https://downloads.appautopatch.app/AppAutoPatch-4.1.0-160.pkg",
		Size:       8314500, SHA256: "2849312de5ef1963adbc2245355f19f05bc2883c21ea6fe92f742e964772c7fa",
		PublisherTeam: "VRP7YQ5V7J", InstallerIdentifier: "xyz.techitout.appAutoPatch.app",
		BundleIdentifier: "xyz.techitout.appAutoPatch",
	}
}

// ListsRelease reports whether one InstalledApplicationList entry is the pinned
// release as a Mac names it. macOS gives the short version in Version as well,
// so the build is not seen and the short version has to stand for it.
func ListsRelease(bundle, shortVersion, version string) bool {
	pin := Pinned()
	return bundle == pin.BundleIdentifier && shortVersion == pin.Version && version == pin.Version
}

// ErrMismatch means the bytes or signed identity do not match the release pin.
var ErrMismatch = errors.New("installer does not match the pinned App Auto-Patch release")

// Verify checks the exact pinned bytes, their Developer ID Installer signature
// and the signed identities. It does not check Apple notarisation, enrolment
// eligibility or delivery authority. A successful result must not enable a Mac.
func Verify(body io.Reader, now time.Time) (flatpkg.Verdict, error) {
	pin := Pinned()
	policy, err := appletrust.Policy(map[string]bool{pin.PublisherTeam: true})
	if err != nil {
		return flatpkg.Verdict{}, err
	}
	return verify(body, pin, policy, now)
}

func verify(body io.Reader, pin Release, policy flatpkg.TrustPolicy, now time.Time) (flatpkg.Verdict, error) {
	if body == nil {
		return flatpkg.Verdict{}, ErrMismatch
	}
	// Read one bounded snapshot so the bytes compared with the pin are the
	// same bytes given to the signature verifier, even if the source changes.
	data, err := io.ReadAll(io.LimitReader(body, pin.Size+1))
	if err != nil {
		return flatpkg.Verdict{}, err
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != pin.Size || hex.EncodeToString(digest[:]) != pin.SHA256 {
		return flatpkg.Verdict{}, ErrMismatch
	}
	verdict, err := flatpkg.Verify(bytes.NewReader(data), int64(len(data)), policy, flatpkg.Target{
		BundleIdentifier: pin.BundleIdentifier, VersionField: flatpkg.BundleVersionField,
	}, now)
	if err != nil {
		return flatpkg.Verdict{}, err
	}
	if verdict.SignerTeamID != pin.PublisherTeam || verdict.InstallerIdentifier != pin.InstallerIdentifier ||
		verdict.InstallerVersion != pin.Version+"."+pin.Build || verdict.TargetVersion != pin.Build {
		return flatpkg.Verdict{}, ErrMismatch
	}
	return verdict, nil
}
