package httpapi

import (
	"reflect"
	"testing"
)

func TestPackageTaxonomyPolicyTermsContributionCopiesCategoryAuthoring(t *testing.T) {
	t.Parallel()
	input := PackageTaxonomyPolicyTermsV1{
		Formulae: PackageTaxonomyTermSectionV1{Allowed: []string{"databases"}},
		Casks:    PackageTaxonomyTermSectionV1{Required: []string{"communication"}},
	}
	domain := input.Domain()
	input.Formulae.Allowed[0] = "mutated"
	if !reflect.DeepEqual(domain.Formulae.Allowed, []string{"databases"}) || !reflect.DeepEqual(domain.Casks.Required, []string{"communication"}) {
		t.Fatalf("domain taxonomy terms = %#v", domain)
	}
}

func TestPackageTaxonomyOpenAPIContributionIsClosed(t *testing.T) {
	t.Parallel()
	document := map[string]any{"components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}, "paths": map[string]any{}}
	addPackageTaxonomyOpenAPI(document)
	_, schemas := openAPIComponents(document)
	policyTerms, ok := schemas["PackageTaxonomyPolicyTermsV1"].(map[string]any)
	if !ok || policyTerms["additionalProperties"] != false {
		t.Fatalf("taxonomy policy terms schema = %#v, want closed object", policyTerms)
	}
	tagCount, ok := schemas["PackageTaxonomyTagCountV1"].(map[string]any)
	if !ok || tagCount["additionalProperties"] != false {
		t.Fatalf("taxonomy tag-count schema = %#v, want closed object", tagCount)
	}
}
