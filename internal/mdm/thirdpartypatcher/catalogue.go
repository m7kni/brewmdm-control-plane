// Package thirdpartypatcher is the versioned, console-edited profile for
// Third-Party-Patcher, an opt-in endpoint patcher (#1706). It owns the pinned
// upstream catalogue, the preset and its controls, validation, rendering and
// the append-only revisions. It delivers nothing: a publication only records
// the exact profile bytes a delivery may later install (#1707).
package thirdpartypatcher

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
)

// The catalogue is embedded, so what upstream publishes next can change nothing
// here until a maintainer regenerates it with tools/tppcatalogue and the diff is
// reviewed.
// Every directory holds parts of upstream files, so each also carries upstream's
// MIT notice, which ships in the binary with them.
//
//go:embed catalogue/*/LICENSE catalogue/*/release.json catalogue/*/*.mobileconfig
var catalogueFiles embed.FS

// PreferenceDomain is the managed preference domain upstream reads.
const PreferenceDomain = custompref.PatcherPreferenceDomain

// DefaultRelease is the release a new profile uses.
const DefaultRelease = "1.5.5"

// supportedReleases are the releases a profile may select. The other catalogue
// directories are references the reviewable diffs compare against.
var supportedReleases = []string{"1.5.5"}

// File is one upstream file, pinned by digest.
type File struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Binary is one released program, pinned by digest, with the identifier and team
// its embedded code directory is signed for.
type Binary struct {
	File
	Identifier string `json:"identifier"`
	Team       string `json:"team"`
}

// Package is the released installer the catalogue was compared with.
type Package struct {
	Name       string `json:"name"`
	Bytes      int64  `json:"bytes"`
	SHA256     string `json:"sha256"`
	Identifier string `json:"identifier"`
	Version    string `json:"version"`
}

// Key is one upstream preference name as the pinned files describe it. Type is
// the property-list type the released source reads, or the manifest's type for
// a name the source does not read.
type Key struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// ManifestType and ManifestDefault are the profile manifest's; empty and
	// nil when the manifest does not define the name.
	ManifestType    string          `json:"manifestType,omitempty"`
	ManifestDefault json.RawMessage `json:"manifestDefault,omitempty"`
	// SourceDefault is the released source's fallback expression.
	SourceDefault string   `json:"sourceDefault,omitempty"`
	Choices       []string `json:"choices,omitempty"`
	AppMinimum    string   `json:"appMinimum,omitempty"`
	// ExampleType is the type the upstream example gives the name.
	ExampleType string `json:"exampleType,omitempty"`
	// Layout is true when the manifest's editor layout lists the name.
	Layout bool `json:"layout,omitempty"`
	// ReadBy are the released binaries that carry the name.
	ReadBy []string `json:"readBy,omitempty"`
}

// Release is one pinned upstream revision.
type Release struct {
	FormatVersion int      `json:"formatVersion"`
	Tag           string   `json:"tag"`
	Revision      string   `json:"revision"`
	Released      bool     `json:"released"`
	Package       *Package `json:"package"`
	Files         []File   `json:"files"`
	Binaries      []Binary `json:"binaries"`
	Keys          []Key    `json:"keys"`

	notifier []byte
	access   []byte
}

// Upstream paths of the two profile examples a release pins byte for byte.
const (
	NotifierExamplePath = "MDM Examples/PatcherNotifier Notifications.mobileconfig"
	AccessExamplePath   = "PPPC/Available Software_PPPC.mobileconfig"
)

// Key returns the named key.
func (r *Release) Key(name string) (Key, bool) {
	index, found := slices.BinarySearchFunc(r.Keys, name, func(key Key, target string) int {
		switch {
		case key.Name < target:
			return -1
		case key.Name > target:
			return 1
		default:
			return 0
		}
	})
	if !found {
		return Key{}, false
	}
	return r.Keys[index], true
}

// Reads reports whether the release's source reads the named preference.
func (r *Release) Reads(name string) bool {
	key, found := r.Key(name)
	return found && key.SourceDefault != ""
}

// Catalogue is the set of releases a profile may select.
type Catalogue struct {
	releases []*Release
}

// ErrCatalogue is returned when the embedded catalogue cannot be used. Callers
// fail closed.
var ErrCatalogue = errors.New("third-party patcher catalogue is unavailable")

// NewCatalogue loads the supported releases from the embedded catalogue.
func NewCatalogue() (*Catalogue, error) {
	catalogue := &Catalogue{}
	for _, tag := range supportedReleases {
		release, err := loadRelease(tag)
		if err != nil {
			return nil, err
		}
		if !release.Released || release.Package == nil {
			return nil, fmt.Errorf("%w: %s is not a release", ErrCatalogue, tag)
		}
		catalogue.releases = append(catalogue.releases, release)
	}
	return catalogue, nil
}

// Releases are the releases a profile may select, newest first.
func (c *Catalogue) Releases() []*Release {
	if c == nil {
		return nil
	}
	return slices.Clone(c.releases)
}

// Release returns one selectable release.
func (c *Catalogue) Release(tag string) (*Release, bool) {
	if c == nil {
		return nil, false
	}
	for _, release := range c.releases {
		if release.Tag == tag {
			return release, true
		}
	}
	return nil, false
}

func loadRelease(directory string) (*Release, error) {
	raw, err := catalogueFiles.ReadFile("catalogue/" + directory + "/release.json")
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCatalogue, directory)
	}
	release, err := DecodeRelease(raw)
	if err != nil {
		return nil, err
	}
	if release.Tag != directory {
		return nil, fmt.Errorf("%w: %s describes %s", ErrCatalogue, directory, release.Tag)
	}
	if _, err := catalogueFiles.ReadFile("catalogue/" + directory + "/LICENSE"); err != nil {
		return nil, fmt.Errorf("%w: %s has no licence notice", ErrCatalogue, directory)
	}
	// A reference revision pins digests only; a release also pins the examples.
	if release.Released && release.Package != nil {
		if release.notifier, err = catalogueFiles.ReadFile("catalogue/" + directory + "/patcher-notifier.mobileconfig"); err != nil {
			return nil, fmt.Errorf("%w: %s notifier example", ErrCatalogue, directory)
		}
		if release.access, err = catalogueFiles.ReadFile("catalogue/" + directory + "/available-software-pppc.mobileconfig"); err != nil {
			return nil, fmt.Errorf("%w: %s access example", ErrCatalogue, directory)
		}
	}
	return release, nil
}

// DecodeRelease decodes release.json strictly and requires its keys sorted and
// distinct.
func DecodeRelease(raw []byte) (*Release, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var release Release
	if err := decoder.Decode(&release); err != nil || decoder.Decode(&struct{}{}) != io.EOF || release.FormatVersion != 1 || release.Tag == "" || len(release.Keys) == 0 {
		return nil, fmt.Errorf("%w: malformed release", ErrCatalogue)
	}
	for index := 1; index < len(release.Keys); index++ {
		if release.Keys[index-1].Name >= release.Keys[index].Name {
			return nil, fmt.Errorf("%w: keys are not sorted", ErrCatalogue)
		}
	}
	return &release, nil
}

// KeyChange is one difference in a key both releases define.
type KeyChange struct {
	Name  string `json:"name"`
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// FileChange is one pinned file or binary whose bytes differ.
type FileChange struct {
	Path string `json:"path"`
	From string `json:"from"`
	To   string `json:"to"`
}

// ReleaseDiff is the reviewable comparison of two pinned revisions.
type ReleaseDiff struct {
	From    string       `json:"from"`
	To      string       `json:"to"`
	Added   []string     `json:"added"`
	Removed []string     `json:"removed"`
	Changed []KeyChange  `json:"changed"`
	Files   []FileChange `json:"files"`
}

// CompareReleases reports every addition, removal, type change and default
// change between two pinned revisions, and every pinned file that differs.
func CompareReleases(from, to *Release) ReleaseDiff {
	diff := ReleaseDiff{From: from.Tag, To: to.Tag, Added: []string{}, Removed: []string{}, Changed: []KeyChange{}, Files: []FileChange{}}
	for _, key := range from.Keys {
		if _, found := to.Key(key.Name); !found {
			diff.Removed = append(diff.Removed, key.Name)
		}
	}
	for _, key := range to.Keys {
		before, found := from.Key(key.Name)
		if !found {
			diff.Added = append(diff.Added, key.Name)
			continue
		}
		for _, field := range []struct {
			name     string
			from, to string
		}{
			{"type", before.Type, key.Type},
			{"manifestType", before.ManifestType, key.ManifestType},
			{"manifestDefault", string(before.ManifestDefault), string(key.ManifestDefault)},
			{"sourceDefault", before.SourceDefault, key.SourceDefault},
			{"exampleType", before.ExampleType, key.ExampleType},
		} {
			if field.from != field.to {
				diff.Changed = append(diff.Changed, KeyChange{Name: key.Name, Field: field.name, From: field.from, To: field.to})
			}
		}
		if !reflect.DeepEqual(before.Choices, key.Choices) {
			diff.Changed = append(diff.Changed, KeyChange{Name: key.Name, Field: "choices", From: fmt.Sprint(before.Choices), To: fmt.Sprint(key.Choices)})
		}
	}
	digests := func(release *Release) map[string]string {
		out := map[string]string{}
		for _, file := range release.Files {
			out[file.Path] = file.SHA256
		}
		return out
	}
	before, after := digests(from), digests(to)
	paths := make([]string, 0, len(before)+len(after))
	for path := range before {
		paths = append(paths, path)
	}
	for path := range after {
		if _, found := before[path]; !found {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		if before[path] != after[path] {
			diff.Files = append(diff.Files, FileChange{Path: path, From: before[path], To: after[path]})
		}
	}
	return diff
}
