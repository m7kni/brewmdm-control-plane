package thirdpartypatcher

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// Workflow B: https://appautopatch.app/admin/custom-installomator/ . Stage
// the reviewed source files in a signed flat package, root:wheel, executable
// Installomator.sh. Apply the managed updater locks and ignore-all profile
// first. Replace the entire fragments tree and script together while stopped,
// never overlaying a previous labels directory. The pinned AAP build installs
// the helper independently. Never package it or accept a successful package
// receipt as proof of these bytes. Read back the entire set before activation.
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
// instruction to enable updates. A single title keeps its original binding.
// For several titles, CanonicalLabels maps each catalogue label to its fragment.
type DefinitionPayload struct {
	Source          string
	Root            string
	CanonicalLabel  string
	Files           []DefinitionFile
	Helper          DefinitionFile
	CanonicalLabels map[string]string `json:",omitempty"`
}

func (m DefinitionPayload) labels() []string {
	if len(m.CanonicalLabels) == 0 {
		return []string{m.CanonicalLabel}
	}
	return slices.Sorted(maps.Values(m.CanonicalLabels))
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
		Files: []DefinitionFile{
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

// Each case is present verbatim in the same v10.10 script. The Firefox and
// Chrome DMG cases explicitly recommend the package cases instead. For these
// four titles the catalogue installer team also matches the case's expectedTeamID.
var sharedLabels = [...]struct {
	label, bundle, team string
	size                int
	digest              string
}{
	{"firefoxpkg", "org.mozilla.firefox", "43AQ936H96", 390, "aa9e74512cb9d03e7d5c5f844a444ee5359c68ca50e96e57946292d2d330afc3"},
	{"googlechromepkg", "com.google.Chrome", "EQHXZ8M8AV", 978, "fa937ec24ea34cf90fd185abe3ae056444dfc36524c6b420f2348c1eccd58a5c"},
	{"microsoftedge", "com.microsoft.edgemac", "UBF8T346G9", 368, "9bcb4ca650d0a51b7ed820ee313a9055c1dd784bd45f1aff66f8ef35f0de3f7c"},
	{"nextcloud", "com.nextcloud.desktopclient", "NKUJUXUJ3B", 255, "f08d01f05c640cc2b09e3e5334c2ddbacba995ffafb6be13f461e40b43c9899b"},
}

func sharedDefinitions(label string) DefinitionPayload {
	m := audioDefinitions()
	m.CanonicalLabel = label
	for _, entry := range sharedLabels {
		m.Files = append(m.Files, DefinitionFile{"fragments/labels/" + entry.label + ".sh", entry.size, entry.digest})
	}
	return m
}

// SameSource compares the complete tree, including the separately supplied
// helper. The label selected for an individual title is not a package file list.
func (m DefinitionPayload) SameSource(other DefinitionPayload) bool {
	return len(m.Files) != 0 && m.Source == other.Source && m.Root == other.Root && m.Helper == other.Helper && slices.Equal(m.Files, other.Files)
}

// ReviewedDefinitions checks one update-only binding against the shared tree.
func ReviewedDefinitions(pin aaprelease.Release, title AppAutoPatchTitle) (DefinitionPayload, bool) {
	if pin != aaprelease.Pinned() || pin.Version != "4.1.0" || pin.Build != "160" ||
		pin.SHA256 != "2849312de5ef1963adbc2245355f19f05bc2883c21ea6fe92f742e964772c7fa" || title.Install != InstallUpdate {
		return DefinitionPayload{}, false
	}
	if (title.PatcherLabel == "audacity" || title.PatcherLabel == "audacity3") &&
		title.TargetBundleIdentifier == "org.audacityteam.audacity" && title.PublisherTeamID == audioInstallerTeam {
		return CurrentDefinitionSource(), true
	}
	for _, entry := range sharedLabels {
		if title.PatcherLabel == entry.label && title.TargetBundleIdentifier == entry.bundle && title.PublisherTeamID == entry.team {
			return sharedDefinitions(entry.label), true
		}
	}
	return DefinitionPayload{}, false
}

// LegacyDefinitionSource is the tree understood by readers that cannot
// advertise an expanded allowlist. It does not follow package promotion.
func LegacyDefinitionSource() DefinitionPayload { return audioDefinitions() }

// CurrentDefinitionSource is the package required for all new reviews.
func CurrentDefinitionSource() DefinitionPayload { return SharedDefinitionSourceV1() }

// SharedDefinitionSourceV1 pins the reader's locations independently of later
// changes to the package accepted for new assignments.
func SharedDefinitionSourceV1() DefinitionPayload { return sharedDefinitions("audacity3") }

// FileMatch is the reviewed tree as a containment pattern for the file list a
// catalogue revision stores. Compare the number of files as well.
func (m DefinitionPayload) FileMatch() []map[string]any {
	files := make([]map[string]any, 0, len(m.Files))
	for _, file := range m.Files {
		files = append(files, map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256})
	}
	return files
}

func refersToReviewedTitle(title AppAutoPatchTitle) bool {
	if strings.EqualFold(title.PatcherLabel, "audacity") || strings.EqualFold(title.PatcherLabel, "audacity3") || strings.EqualFold(title.TargetBundleIdentifier, "org.audacityteam.audacity") {
		return true
	}
	for _, entry := range sharedLabels {
		if strings.EqualFold(title.PatcherLabel, entry.label) || strings.EqualFold(title.TargetBundleIdentifier, entry.bundle) {
			return true
		}
	}
	return false
}

// A planning selection cannot add an unreviewed title to a live publication.
func reviewSelection(pin aaprelease.Release, titles []AppAutoPatchTitle) (*DefinitionPayload, error) {
	if !slices.ContainsFunc(titles, refersToReviewedTitle) {
		return nil, nil
	}
	source := CurrentDefinitionSource()
	seen := make(map[string]bool, len(titles))
	labels := make(map[string]string, len(titles))
	for _, title := range titles {
		review, ok := ReviewedDefinitions(pin, title)
		if !ok || !review.SameSource(source) || seen[review.CanonicalLabel] {
			return nil, &IssuesError{Issues: []Issue{{
				Code: "invalid-title-binding", Severity: SeverityInvalid, Field: "titles", Message: "Select distinct reviewed titles with matching labels, bundles, publishers and installer build.",
			}}}
		}
		if len(titles) == 1 {
			return &review, nil
		}
		seen[review.CanonicalLabel] = true
		labels[title.PatcherLabel] = review.CanonicalLabel
	}
	source.CanonicalLabel, source.CanonicalLabels = "", labels
	return &source, nil
}

// VerifyDefinitionSource checks the full package input before signing, without
// running a script, resolving a branch or downloading a vendor application.
func VerifyDefinitionSource(pin aaprelease.Release, title AppAutoPatchTitle, files map[string][]byte) bool {
	manifest, ok := ReviewedDefinitions(pin, title)
	return ok && matchesDefinitionFiles(manifest.Files, files)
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
	// JSON sorts string map keys. Single-title bindings omit the map entirely.
	data, _ := json.Marshal(m)
	return string(data)
}
