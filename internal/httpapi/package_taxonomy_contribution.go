package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"

// PackageTaxonomyPolicyTermsV1 is the additive category-authoring member for
// the existing explicit policy-terms activation document. Root wiring expands
// it before policy.NewAuthoringInputWithTerms is called.
type PackageTaxonomyPolicyTermsV1 struct {
	Formulae PackageTaxonomyTermSectionV1 `json:"formulae"`
	Casks    PackageTaxonomyTermSectionV1 `json:"casks"`
}

type PackageTaxonomyTermSectionV1 struct {
	Allowed    []string `json:"allowed"`
	Required   []string `json:"required"`
	Prohibited []string `json:"prohibited"`
}

func (terms PackageTaxonomyPolicyTermsV1) Domain() packagetaxonomy.CategoryPolicyTerms {
	return packagetaxonomy.CategoryPolicyTerms{
		Formulae: terms.Formulae.domain(),
		Casks:    terms.Casks.domain(),
	}
}

func (section PackageTaxonomyTermSectionV1) domain() packagetaxonomy.CategoryTermSection {
	return packagetaxonomy.CategoryTermSection{
		Allowed:    append([]string(nil), section.Allowed...),
		Required:   append([]string(nil), section.Required...),
		Prohibited: append([]string(nil), section.Prohibited...),
	}
}
