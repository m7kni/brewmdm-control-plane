package thirdpartypatcher

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// Workflow B: https://appautopatch.app/admin/custom-installomator/ . Stage
// the three source files in a signed flat package, root:wheel, executable
// Installomator.sh. Apply the managed updater locks and ignore-all profile
// first. Replace the entire fragments tree and script together while stopped,
// never overlaying a previous labels directory. The pinned AAP build installs
// the helper independently. Never package it or accept a successful package
// receipt as proof of these bytes. Read back all four files before activation.
const definitionRoot = "/Library/Application Support/AppAutoPatch/Installomator/"

// DefinitionFile describes a regular file relative to the Installomator root.
// Source and device checks use the same paths and hashes. The device reader
// must enumerate the complete fragments tree and reject links and non-files.
type DefinitionFile struct {
	Path   string
	Size   int
	SHA256 string
}

// DefinitionPayload is the manifest for a single reviewed source, not an
// instruction to enable updates. CanonicalLabel names the fragment on disk.
type DefinitionPayload struct {
	Source         string
	Root           string
	CanonicalLabel string
	Files          [3]DefinitionFile
	Helper         DefinitionFile
}

// The v10.10 script contains both the exact functions and audacity3 case
// fragment from this commit. The case accepts audacity and audacity3, both
// selecting the same universal 3.x DMG and expectedTeamID. Use audacity3 for
// lookup, not an invented audacity.sh. The bundle ID is from Audacity 3's
// MacOSXBundleInfo.plist.in. Audacity 4 is not a substitute.
func audioDefinitions() DefinitionPayload {
	return DefinitionPayload{
		Source:         "https://raw.githubusercontent.com/Installomator/Installomator/429b09884af16d8e26dba14c5573051c2b004df8/",
		Root:           definitionRoot,
		CanonicalLabel: "audacity3",
		Files: [3]DefinitionFile{
			{"Installomator.sh", 677099, "3ed5d385cd8d4a0d8f61c58ee11d89322f0298ed4700863a62cb13857ff175db"},
			{"fragments/functions.sh", 43023, "85f8a4cde460a18bef503977563101e73739dc7a238295f828126039cd1ae29b"},
			{"fragments/labels/audacity3.sh", 503, "4d4c30a0ab7dac9ef24df70499c4b3866e799fd1ee402a344d16f6d57e49a8ce"},
		},
		Helper: DefinitionFile{"LabelVersionHelper.zsh", 11179, "a9fcbb608f4ce28d8dc7c20b4662728f6dfcde35cc2a3906fbf587c197228aa8"},
	}
}

// audioInstallerTeam signs the vendor's 3.7.9 installer package. A catalogue
// item's publisher is the team that signs its packages, not the label's
// expectedTeamID, which signs the app that App Auto-Patch installs.
const audioInstallerTeam = "6ZE93BN9HZ"

// ReviewedDefinitions qualifies one update-only catalogue binding. Other
// catalogue items remain available for planning only. Do not inherit a new
// installer just because its preference keys or version string still match.
func ReviewedDefinitions(pin aaprelease.Release, title AppAutoPatchTitle) (DefinitionPayload, bool) {
	if pin != aaprelease.Pinned() || pin.Version != "4.1.0" || pin.Build != "160" ||
		pin.SHA256 != "2849312de5ef1963adbc2245355f19f05bc2883c21ea6fe92f742e964772c7fa" ||
		title.Install != InstallUpdate || (title.PatcherLabel != "audacity" && title.PatcherLabel != "audacity3") ||
		title.TargetBundleIdentifier != "org.audacityteam.audacity" || title.PublisherTeamID != audioInstallerTeam {
		return DefinitionPayload{}, false
	}
	return audioDefinitions(), true
}

// CurrentDefinitionSource is the one reviewed source this server can deliver.
// Package admission checks against it before any title selects it.
func CurrentDefinitionSource() DefinitionPayload { return audioDefinitions() }

// FileMatch is the reviewed tree as a containment pattern for the file list a
// catalogue revision stores. Compare the number of files as well.
func (m DefinitionPayload) FileMatch() []map[string]any {
	files := make([]map[string]any, 0, len(m.Files))
	for _, file := range m.Files {
		files = append(files, map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256})
	}
	return files
}

func refersToAudio(title AppAutoPatchTitle) bool {
	return strings.EqualFold(title.PatcherLabel, "audacity") || strings.EqualFold(title.PatcherLabel, "audacity3") || title.TargetBundleIdentifier == "org.audacityteam.audacity"
}

// VerifyDefinitionSource checks the full package input before signing, without
// running a script, resolving a branch or downloading a vendor application.
func VerifyDefinitionSource(pin aaprelease.Release, title AppAutoPatchTitle, files map[string][]byte) bool {
	manifest, ok := ReviewedDefinitions(pin, title)
	return ok && matchesDefinitionFiles(manifest.Files[:], files)
}

func matchesDefinitionFiles(want []DefinitionFile, files map[string][]byte) bool {
	if len(files) != len(want) {
		return false
	}
	for _, file := range want {
		body, present := files[file.Path]
		if !present || len(body) != file.Size {
			return false
		}
		digest := sha256.Sum256(body)
		if hex.EncodeToString(digest[:]) != file.SHA256 {
			return false
		}
	}
	return true
}

// MatchesDefinitionReadback checks the full regular-file inventory under
// fragments plus the executable and AAP's helper. The caller checks ownership,
// script execute permission and managed preferences separately. A match is not
// activation authority, nor proof that the title is installed or outdated.
func MatchesDefinitionReadback(pin aaprelease.Release, title AppAutoPatchTitle, observed []DefinitionFile) bool {
	manifest, ok := ReviewedDefinitions(pin, title)
	if !ok || len(observed) != len(manifest.Files)+1 {
		return false
	}
	remaining := map[DefinitionFile]bool{manifest.Helper: true}
	for _, f := range manifest.Files {
		remaining[f] = true
	}
	for _, f := range observed {
		if !remaining[f] {
			return false
		}
		delete(remaining, f)
	}
	return len(remaining) == 0
}

func (m DefinitionPayload) binding() string {
	// Fixed struct of strings, integers and arrays; no maps or optional fields.
	data, _ := json.Marshal(m)
	return string(data)
}
