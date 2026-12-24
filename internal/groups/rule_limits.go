package groups

// RuleLimits exposes the existing targeting domain bounds for read-only schema
// publication. It does not define another rule vocabulary or policy authority.
func RuleLimits() (maximumDepth, maximumPredicates int) {
	return maximumRuleDepth, maximumRuleTerms
}
