package pkgcatalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

const microsoftEdgeDiscoveryURL = "https://edgeupdates.microsoft.com/api/products"

func edgeStableRelease(raw []byte, source titles.ReleaseSource) curatedRelease {
	var products []json.RawMessage
	if source.Token != "microsoft-edge" || json.Unmarshal(raw, &products) != nil {
		return curatedRelease{}
	}
	var releases json.RawMessage
	for _, product := range products {
		fields := releaseObject(product, "Product", "Releases")
		name := fields.text("Product")
		if name == "" {
			return curatedRelease{}
		}
		if name != "Stable" {
			continue
		}
		if releases != nil || fields["Releases"] == nil {
			return curatedRelease{}
		}
		releases = fields["Releases"]
	}
	return edgeUniversalPackage(releases, source.InstallerURL)
}

func edgeUniversalPackage(raw json.RawMessage, installerTemplate string) curatedRelease {
	var releases []json.RawMessage
	if json.Unmarshal(raw, &releases) != nil {
		return curatedRelease{}
	}
	var candidate curatedRelease
	for _, release := range releases {
		fields := releaseObject(release, "Platform", "Architecture", "ProductVersion", "Artifacts")
		platform, arch := fields.text("Platform"), fields.text("Architecture")
		if platform == "" || arch == "" {
			return curatedRelease{}
		}
		if platform != "MacOS" || arch != "universal" {
			continue
		}
		location, digest, valid := edgePackageArtifact(fields["Artifacts"])
		if !valid {
			return curatedRelease{}
		}
		if location == "" {
			// A historical entry without a PKG is not a download candidate.
			continue
		}
		version := fields.text("ProductVersion")
		installer := edgeReviewedInstaller(installerTemplate, version, location)
		if candidate.installerURL != "" || installer == "" {
			return curatedRelease{}
		}
		candidate = curatedRelease{version: version, installerURL: installer, digest: digest}
	}
	return candidate
}

func edgePackageArtifact(raw json.RawMessage) (string, [sha256.Size]byte, bool) {
	var artifacts []json.RawMessage
	var digest [sha256.Size]byte
	if json.Unmarshal(raw, &artifacts) != nil {
		return "", digest, false
	}
	var location string
	for _, artifact := range artifacts {
		fields := releaseObject(artifact, "ArtifactName", "Location", "HashAlgorithm", "Hash")
		name := fields.text("ArtifactName")
		if name == "" {
			return "", digest, false
		}
		if name != "pkg" {
			continue
		}
		current, hash := fields.text("Location"), fields.text("Hash")
		if location != "" || current == "" || fields.text("HashAlgorithm") != "SHA256" || len(hash) != hex.EncodedLen(len(digest)) {
			return "", digest, false
		}
		if _, err := hex.Decode(digest[:], []byte(hash)); err != nil {
			return "", digest, false
		}
		location = current
	}
	return location, digest, true
}

// The feed contributes the release ID and version. The origin, path layout
// and PKG basename pattern all come from the shipped installer template.
func edgeReviewedInstaller(template, version, location string) string {
	prefix, suffix, hasRelease := strings.Cut(template, "{release}")
	if !hasRelease || version == "" {
		return ""
	}
	suffix = strings.ReplaceAll(suffix, "{version}", version)
	rest, hasPrefix := strings.CutPrefix(location, prefix)
	id, hasSuffix := strings.CutSuffix(rest, suffix)
	if !hasPrefix || !hasSuffix {
		return ""
	}
	releaseID, err := canonicalid.Read(id)
	if err != nil || id != releaseID.String() {
		return ""
	}
	return prefix + releaseID.String() + suffix
}
