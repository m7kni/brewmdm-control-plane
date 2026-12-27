// Package appinstall builds immutable, server-hosted enterprise package
// manifests. It never fetches the package or an operator-provided manifest.
package appinstall

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/micromdm/plist"
)

var ErrInvalidManifest = errors.New("invalid enterprise application manifest")

type Package struct {
	URL       string
	SHA256    [32]byte
	Size      int64
	ChunkSize int
	Chunks    [][32]byte
}

// NewID returns the canonical 128-bit opaque delivery identifier used to bind
// a fixed manifest route to one immutable stored request.
func NewID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (packageFile Package) Validate() error {
	parsed, err := url.Parse(packageFile.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path == "" || packageFile.Size <= 0 {
		return ErrInvalidManifest
	}
	if (packageFile.ChunkSize == 0) != (len(packageFile.Chunks) == 0) || packageFile.ChunkSize < 0 || len(packageFile.Chunks) > 4096 {
		return ErrInvalidManifest
	}
	if packageFile.ChunkSize > 0 && int64(len(packageFile.Chunks)) != (packageFile.Size+int64(packageFile.ChunkSize)-1)/int64(packageFile.ChunkSize) {
		return ErrInvalidManifest
	}
	return nil
}

// Manifest returns the fixed bytes served by the control plane. SHA-256 values
// use the hexadecimal representation required by ManifestURL; chunk fields
// are emitted only together.
func (packageFile Package) Manifest(bundleIdentifier, bundleVersion string) ([]byte, error) {
	return packageFile.ManifestWithTitle(bundleIdentifier, bundleVersion, bundleIdentifier)
}

// ManifestWithTitle gives a user-facing package a display title without changing
// the bundle identity or version the device uses to detect updates.
func (packageFile Package) ManifestWithTitle(bundleIdentifier, bundleVersion, title string) ([]byte, error) {
	if err := packageFile.Validate(); err != nil {
		return nil, err
	}
	if bundleIdentifier == "" || bundleVersion == "" || title == "" || len(bundleIdentifier) > 255 || len(bundleVersion) > 255 {
		return nil, ErrInvalidManifest
	}
	asset := map[string]any{
		"kind":   "software-package",
		"url":    packageFile.URL,
		"sha256": hex.EncodeToString(packageFile.SHA256[:]),
	}
	if packageFile.ChunkSize != 0 {
		chunks := make([]string, 0, len(packageFile.Chunks))
		for _, chunk := range packageFile.Chunks {
			chunks = append(chunks, hex.EncodeToString(chunk[:]))
		}
		asset["sha256-size"] = packageFile.ChunkSize
		asset["sha256s"] = chunks
	}
	return plist.Marshal(map[string]any{"items": []any{map[string]any{"assets": []any{asset}, "metadata": map[string]any{"bundle-identifier": bundleIdentifier, "bundle-version": bundleVersion, "kind": "software", "title": title}}}})
}

// VerificationCommand is a fresh InstalledApplicationList command. The queue
// binds it to one delivery before a response can affect its install state.
func VerificationCommand(commandUUID string) ([]byte, error) {
	if !canonicalid.Valid(commandUUID) {
		return nil, ErrInvalidManifest
	}
	return plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "InstalledApplicationList"}})
}
