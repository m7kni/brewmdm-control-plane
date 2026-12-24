package declarative

import (
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// ValidatePredicate rejects predicates that are unavailable for the declared
// payload or disabled by the custom-predicate safety switch. It deliberately
// does not implement or evaluate a predicate grammar.
func ValidatePredicate(declarationType string, payload map[string]any, target schema.Target, customPredicatesEnabled bool) error {
	value, present := payload["Predicate"]
	if !present || schema.FreeFormDeclarationKey(declarationType, "Predicate") {
		return nil
	}
	if err := schema.ValidateKey(schema.FamilyDeclaration, declarationType, "Predicate", target); err != nil {
		return fmt.Errorf("validate declaration predicate: %w", err)
	}
	predicate, ok := value.(string)
	if !ok {
		return fmt.Errorf("declaration predicate must be a string")
	}
	if predicate != "" && !customPredicatesEnabled {
		return fmt.Errorf("declaration predicates are disabled")
	}
	return nil
}
