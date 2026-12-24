// Package updatevariant owns the immutable endpoint-update trust variant
// vocabulary shared by enrollment, inventory, release, and report domains.
package updatevariant

// Variant identifies the verifier surface compiled into an endpoint build.
type Variant string

const (
	Test       Variant = "test"
	Production Variant = "production"
)

// Parse accepts only the frozen endpoint-update variant vocabulary.
func Parse(value string) (Variant, bool) {
	variant := Variant(value)
	return variant, variant.Valid()
}

// Valid reports whether the variant is one of the two build-time variants.
func (variant Variant) Valid() bool {
	return variant == Test || variant == Production
}

// RootEligibility returns the exact protocol root eligibility required by the
// variant. The empty result is fail-closed for an invalid variant.
func (variant Variant) RootEligibility() string {
	switch variant {
	case Test:
		return "test-only"
	case Production:
		return "production"
	default:
		return ""
	}
}

// FromRootEligibility maps protocol trust-root eligibility back to the exact
// endpoint build variant. Unknown eligibility values fail closed.
func FromRootEligibility(value string) (Variant, bool) {
	switch value {
	case "test-only":
		return Test, true
	case "production":
		return Production, true
	default:
		return "", false
	}
}
