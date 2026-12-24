// Package titles holds the catalogue titles BrewMDM ships: common Mac apps
// whose vendors publish a Developer ID signed flat package (#1605). Each
// definition names the package's installer identifier, its vendor's
// Developer ID team, and the app bundle and version field inventory reads.
//
// The definitions file is reviewed data: every entry was read from the
// vendor's own signed package with the catalogue verifier, never typed from
// memory. The publisher teams it names are approved for catalogue admission
// beside the Owner's list in Settings (#1606). Only definitions with a
// reviewed release source support an upstream check.
package titles

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

//go:embed title-definitions.v1.json
var definitionsV1 []byte

// Version fields a definition may name, the same closed set the catalogue
// item accepts.
const (
	ShortVersionField  = "CFBundleShortVersionString"
	BundleVersionField = "CFBundleVersion"
)

// PlatformMacOS is the only platform in the reviewed flat package catalogue.
const PlatformMacOS = "macOS"

// EligibilitySourceVerifiedInstaller means a release minimum may be read
// from static eligibility metadata in the exact verified flat PKG, such as
// allowed-os-versions in its Distribution. For archives, use the inner PKG.
// Without a clear declaration the minimum is unknown, not a title default.
const EligibilitySourceVerifiedInstaller = "verified-installer"

// Title is one shipped catalogue title.
type Title struct {
	ID                     string         `json:"id"`
	DisplayName            string         `json:"displayName"`
	InstallerIdentifier    string         `json:"installerIdentifier"`
	PublisherTeamID        string         `json:"publisherTeamId"`
	TargetBundleIdentifier string         `json:"targetBundleIdentifier"`
	TargetVersionField     string         `json:"targetVersionField"`
	ReleaseSource          *ReleaseSource `json:"releaseSource"`
	Archive                *Archive       `json:"archive,omitempty"`
	// The operator DTO projects these facts separately from installer data.
	Platform          string   `json:"-"`
	EligibilitySource string   `json:"-"`
	NonFeed           *NonFeed `json:"-"`
}

// Archive names the vendor archive a title's signed package ships in. The
// package itself is still verified against the title's installer identifier
// and publisher team; the archive only says which member to read. Only ZIP is
// supported. Source is the vendor's own URL for a public archive and is
// absent when entitlement requires the customer to supply the archive.
type Archive struct {
	Format        string   `json:"format"`
	Member        string   `json:"member"`
	Entitlement   string   `json:"entitlement"`
	SourceURL     string   `json:"sourceUrl"`
	Architectures []string `json:"architectures"`
}

// Archive formats and entitlements a definition may name.
const (
	ArchiveZIP               = "zip"
	EntitlementPublic        = "public"
	EntitlementCustomerGiven = "customer-supplied"
)

func (archive Archive) valid() bool {
	if archive.Format != ArchiveZIP || !validText(archive.Member) || strings.ContainsAny(archive.Member, "/\\\x00") ||
		!strings.HasSuffix(archive.Member, ".pkg") || !validMacArchitectures(archive.Architectures) {
		return false
	}
	switch archive.Entitlement {
	case EntitlementPublic:
		return strings.HasPrefix(archive.SourceURL, "https://") && validText(archive.SourceURL)
	case EntitlementCustomerGiven:
		return archive.SourceURL == ""
	}
	return false
}

// ReleaseSource keeps version discovery separate from the signed installer.
// A nil source means the operator supplies the package or its URL.
type ReleaseSource struct {
	DiscoveryURL  string   `json:"discoveryUrl"`
	InstallerURL  string   `json:"installerUrl"`
	Token         string   `json:"token"`
	Channel       string   `json:"channel"`
	Architectures []string `json:"architectures"`
	UpdateOwner   string   `json:"updateOwner"`
}

// Manual intake kinds for reviewed titles without a release feed. Customer
// upload describes how the package enters the catalogue, not an entitlement.
const (
	IntakePublicArchive  = "public-archive"
	IntakeCustomerUpload = "customer-upload"
	UpdateOwnerVendor    = "vendor"
)

// NonFeed records documented intake and update behaviour, not a source that
// can be polled or a claim about an organisation's configured policy.
type NonFeed struct {
	Intake                string   `json:"intake"`
	Channel               string   `json:"channel"`
	Architectures         []string `json:"architectures"`
	UpdateOwner           string   `json:"updateOwner"`
	UpdateBehaviour       string   `json:"updateBehaviour"`
	EnterpriseAlternative string   `json:"enterpriseAlternative"`
}

func (facts NonFeed) valid(archive *Archive) bool {
	if facts.Channel != "stable" || !validMacArchitectures(facts.Architectures) || facts.UpdateOwner != UpdateOwnerVendor ||
		!validText(facts.UpdateBehaviour) || !validText(facts.EnterpriseAlternative) {
		return false
	}
	switch facts.Intake {
	case IntakePublicArchive:
		return archive != nil && archive.Entitlement == EntitlementPublic && slices.Equal(facts.Architectures, archive.Architectures)
	case IntakeCustomerUpload:
		return archive == nil
	}
	return false
}

func validMacArchitectures(architectures []string) bool {
	seen := map[string]bool{}
	for _, architecture := range architectures {
		if (architecture != "arm64" && architecture != "x86_64") || seen[architecture] {
			return false
		}
		seen[architecture] = true
	}
	return len(seen) > 0
}

type titleDefinition struct {
	Title
	Platform          string   `json:"platform"`
	EligibilitySource string   `json:"eligibilitySource"`
	NonFeed           *NonFeed `json:"nonFeed"`
}

type document struct {
	FormatVersion int               `json:"formatVersion"`
	Titles        []titleDefinition `json:"titles"`
}

// ErrInvalid means the shipped definitions file breaks its own contract.
var ErrInvalid = errors.New("shipped catalogue title definitions are invalid")

var (
	idPattern   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	teamPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)
)

func validText(value string) bool {
	return value != "" && len(value) <= 255 && utf8.ValidString(value) && strings.TrimSpace(value) == value
}

// Shipped returns the shipped titles, ordered by ID. Every title has a
// distinct ID, installer identifier and target bundle.
func Shipped() ([]Title, error) {
	return parse(definitionsV1)
}

func parse(raw []byte) ([]Title, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var doc document
	if err := decoder.Decode(&doc); err != nil || decoder.More() || doc.FormatVersion != 1 || len(doc.Titles) == 0 {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	shipped := make([]Title, 0, len(doc.Titles))
	for _, definition := range doc.Titles {
		title := definition.Title
		if !idPattern.MatchString(title.ID) || len(title.ID) > 64 || !validText(title.DisplayName) || !validText(title.InstallerIdentifier) ||
			!validText(title.TargetBundleIdentifier) || !teamPattern.MatchString(title.PublisherTeamID) ||
			(title.TargetVersionField != ShortVersionField && title.TargetVersionField != BundleVersionField) ||
			definition.Platform != PlatformMacOS || definition.EligibilitySource != EligibilitySourceVerifiedInstaller {
			return nil, ErrInvalid
		}
		if title.Archive != nil && !title.Archive.valid() {
			return nil, ErrInvalid
		}
		if definition.NonFeed != nil && (title.ReleaseSource != nil || !definition.NonFeed.valid(title.Archive)) {
			return nil, ErrInvalid
		}
		for _, key := range []string{"id:" + title.ID, "installer:" + title.InstallerIdentifier, "bundle:" + title.TargetBundleIdentifier} {
			if seen[key] {
				return nil, ErrInvalid
			}
			seen[key] = true
		}
		title.Platform, title.EligibilitySource = definition.Platform, definition.EligibilitySource
		title.NonFeed = definition.NonFeed
		shipped = append(shipped, title)
	}
	if !slices.IsSortedFunc(shipped, func(a, b Title) int { return compare(a.ID, b.ID) }) {
		return nil, ErrInvalid
	}
	return shipped, nil
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// PublisherTeams returns the Developer ID teams of the shipped titles.
func PublisherTeams() (map[string]bool, error) {
	shipped, err := Shipped()
	if err != nil {
		return nil, err
	}
	teams := make(map[string]bool, len(shipped))
	for _, title := range shipped {
		teams[title.PublisherTeamID] = true
	}
	return teams, nil
}
