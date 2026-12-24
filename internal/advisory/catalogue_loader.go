package advisory

import (
	_ "embed"
	"errors"
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

// reviewedCatalogueJSON is the one checked-in catalogue shipped with the
// control-plane binary. Candidate snapshots are separate files and are never
// loaded by this path.
//
//go:embed catalogue.json
var reviewedCatalogueJSON []byte

// LoadReviewedCatalogue strictly parses a checked-in or supplied reviewed
// catalogue. It is intentionally usable by startup code and tests alike.
func LoadReviewedCatalogue(raw []byte) (Catalogue, error) {
	if len(raw) == 0 {
		return Catalogue{}, errors.New("reviewed catalogue is empty")
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		return Catalogue{}, fmt.Errorf("load reviewed catalogue: %w", err)
	}
	if err := validateFormulaApprovals(catalogue); err != nil {
		return Catalogue{}, err
	}
	return catalogue, nil
}

// EmbeddedReviewedCatalogue returns a copy of the checked-in catalogue bytes.
// The copy prevents a caller from mutating the embedded startup source.
func EmbeddedReviewedCatalogue() ([]byte, error) {
	if len(reviewedCatalogueJSON) == 0 {
		return nil, errors.New("embedded reviewed catalogue is empty")
	}
	return append([]byte(nil), reviewedCatalogueJSON...), nil
}

// NewCatalogueMapper constructs a fail-closed formula mapper from a reviewed
// catalogue. Only approved exact formula rows enter the lookup table;
// pending, rejected, ambiguous, stale, cask, and custom-tap rows are inert.
func NewCatalogueMapper(catalogue Catalogue) (Mapper, error) {
	if err := ValidateCatalogue(catalogue); err != nil {
		return nil, err
	}
	if err := validateFormulaApprovals(catalogue); err != nil {
		return nil, err
	}
	identities := make(map[FormulaIdentity]PackageIdentity)
	for _, row := range catalogue.Rows {
		if row.Disposition != CatalogueDispositionApproved || row.Formula.Kind != "formula" || row.Formula.Tap != "homebrew/core" {
			continue
		}
		// An approval says which upstream package the formula is, for every
		// version. The advisory's own ranges decide whether one is affected.
		identities[row.Formula] = PackageIdentity{Ecosystem: row.Coordinate.Ecosystem, Name: row.Coordinate.Name}
	}
	return catalogueMapper{version: catalogue.Version, identities: identities}, nil
}

// NewEmbeddedCatalogueMapper loads and validates the reviewed catalogue that
// will be used by runtime wiring. An invalid file is returned as an error so
// startup cannot silently fall back to fewer mappings.
func NewEmbeddedCatalogueMapper() (Mapper, error) {
	catalogue, err := LoadReviewedCatalogue(reviewedCatalogueJSON)
	if err != nil {
		return nil, err
	}
	formulaMapper, err := NewCatalogueMapper(catalogue)
	if err != nil {
		return nil, fmt.Errorf("embedded reviewed catalogue is invalid: %w", err)
	}
	return catalogueMapperWithCasks{formula: formulaMapper}, nil
}

type catalogueMapper struct {
	version    string
	identities map[FormulaIdentity]PackageIdentity
}

func (mapper catalogueMapper) Map(pkg HomebrewPackage) Mapping {
	if pkg.Kind != "formula" || pkg.Tap != "homebrew/core" || pkg.Token == "" || pkg.Version == "" {
		return Mapping{Status: MappingUnmapped}
	}
	identity, ok := mapper.identities[FormulaIdentity{Kind: "formula", Tap: pkg.Tap, Token: pkg.Token}]
	if !ok {
		return Mapping{Status: MappingUnmapped}
	}
	return Mapping{
		Status:           MappingMapped,
		Identity:         PackageIdentity{Ecosystem: identity.Ecosystem, Name: identity.Name, Version: patchcompliance.BaseVersion(pkg.Version)},
		Confidence:       ConfidenceCurated,
		Provenance:       catalogueMappingProvenance(mapper.version, pkg.Token),
		CatalogueVersion: mapper.version,
	}
}

func catalogueMappingProvenance(version, token string) string {
	return "catalogue:" + version + ":formula:homebrew/core/" + token
}

type catalogueMapperWithCasks struct {
	formula Mapper
}

func (mapper catalogueMapperWithCasks) Map(pkg HomebrewPackage) Mapping {
	if pkg.Kind != "cask" {
		return mapper.formula.Map(pkg)
	}
	if pkg.Token == "" || pkg.Version == "" || (pkg.Tap != "homebrew/cask" && pkg.Tap != "") {
		return Mapping{Status: MappingUnmapped}
	}
	rule, ok := curatedCasks[pkg.Token]
	if !ok {
		return Mapping{Status: MappingUnmapped}
	}
	return Mapping{
		Status: MappingMapped,
		Identity: PackageIdentity{
			Ecosystem: "CPE",
			Name:      "cpe:2.3:a:" + cpeEscape(rule.cpeVendor) + ":" + cpeEscape(rule.cpeProduct),
			Version:   pkg.Version,
		},
		Confidence:       ConfidenceCurated,
		Provenance:       rule.provenance,
		CatalogueVersion: curatedCatalogueVersion,
	}
}
