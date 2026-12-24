package updatevariant

import "testing"

func TestVariantMapsExactlyToRootEligibility(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		variant     Variant
		eligibility string
	}{
		{variant: Test, eligibility: "test-only"},
		{variant: Production, eligibility: "production"},
	} {
		parsed, ok := Parse(string(test.variant))
		if !ok || parsed != test.variant || parsed.RootEligibility() != test.eligibility {
			t.Fatalf("Parse(%q) = (%q, %t), eligibility %q", test.variant, parsed, ok, parsed.RootEligibility())
		}
		fromRoot, ok := FromRootEligibility(test.eligibility)
		if !ok || fromRoot != test.variant {
			t.Fatalf("FromRootEligibility(%q) = (%q, %t)", test.eligibility, fromRoot, ok)
		}
	}
}

func TestVariantRejectsUnknownValues(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"", "test-only", "prod", "TEST"} {
		if variant, ok := Parse(value); ok || variant.Valid() || variant.RootEligibility() != "" {
			t.Fatalf("Parse(%q) = (%q, %t)", value, variant, ok)
		}
	}
	for _, value := range []string{"", "test", "prod"} {
		if variant, ok := FromRootEligibility(value); ok || variant != "" {
			t.Fatalf("FromRootEligibility(%q) = (%q, %t)", value, variant, ok)
		}
	}
}
