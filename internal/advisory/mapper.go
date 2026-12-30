// Package advisory translates observed Homebrew packages into the minimum
// upstream identity an advisory provider needs. It deliberately never accepts
// a device identifier: providers learn a package version exists, never where.
package advisory

import "strings"

const curatedCatalogueVersion = "2026-08-11.1"

type MappingStatus string

const (
	MappingMapped   MappingStatus = "mapped"
	MappingUnmapped MappingStatus = "unmapped"
)

type MappingConfidence string

const (
	// ConfidenceCurated means a maintainer reviewed this exact formula-to-
	// upstream identity association. It is not a claim that every formula is
	// represented by this deliberately small catalogue.
	ConfidenceCurated MappingConfidence = "curated"
)

// HomebrewPackage is the package-level observation required to find an
// advisory. Device identity and endpoint metadata are intentionally absent.
type HomebrewPackage struct {
	Kind    string
	Tap     string
	Token   string
	Version string
}

// PackageIdentity is the provider-neutral upstream package coordinate.
type PackageIdentity struct {
	Ecosystem string
	Name      string
	Version   string
	Target    string // Optional deployment platform needed for applicability.
}

type Mapping struct {
	Status           MappingStatus
	Identity         PackageIdentity
	Confidence       MappingConfidence
	Provenance       string
	CatalogueVersion string
}

// Mapper is intentionally total: packages outside a known mapping are an
// explicit outcome rather than a guessed lookup.
type Mapper interface {
	Map(HomebrewPackage) Mapping
}

type curatedCaskIdentity struct {
	cpeVendor  string
	cpeProduct string
	provenance string
}

// curatedCasks is deliberately small. Token-to-CPE association is reviewed;
// the installed bundle version is inserted only after escaping as a CPE 2.3
// component. An unknown token is never converted into a guessed CPE.
var curatedCasks = map[string]curatedCaskIdentity{
	"firefox": {cpeVendor: "mozilla", cpeProduct: "firefox", provenance: "homebrew-cask-to-nvd-cpe:mozilla:firefox"},
	"vlc":     {cpeVendor: "videolan", cpeProduct: "vlc_media_player", provenance: "homebrew-cask-to-nvd-cpe:videolan:vlc_media_player"},
}

// NewCuratedMapper is retained as the compatibility constructor used by
// existing callers. Formula mappings now come from the embedded reviewed
// catalogue; casks remain the separate BMC-0099 mapping surface.
func NewCuratedMapper() Mapper {
	mapper, err := NewEmbeddedCatalogueMapper()
	if err != nil {
		panic(err)
	}
	return mapper
}

// cpeEscape quotes a literal CPE 2.3 formatted-string component. An empty
// result means there is no literal component to send.
func cpeEscape(value string) string {
	if value == "-" { // A lone hyphen means NOT APPLICABLE, not a version.
		return ""
	}
	var result strings.Builder
	for index := range len(value) {
		character := value[index]
		if character <= ' ' || character > '~' {
			return ""
		}
		literal := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '.' || character == '-' || character == '_'
		if !literal {
			result.WriteByte('\\')
		}
		result.WriteByte(character)
	}
	return result.String()
}
