package conformance

import "testing"

func TestEvaluateSPDXCompoundPolicy(t *testing.T) {
	forbidden := map[string]struct{}{"GPL-3.0-only": {}}
	tests := []struct {
		name, expression string
		want             LicenceOutcome
	}{
		{"or admits when one operand is permitted", "Apache-2.0 OR GPL-3.0-only", LicencePermitted},
		{"and refuses when one operand is forbidden", "Apache-2.0 AND GPL-3.0-only", LicenceForbidden},
		{"parenthesized expression", "MIT AND (Apache-2.0 OR GPL-3.0-only)", LicencePermitted},
		{"with matches licence operand", "GPL-3.0-only WITH Classpath-exception-2.0", LicenceForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := EvaluateSPDX(test.expression, forbidden); got != test.want {
				t.Fatalf("EvaluateSPDX(%q) = %q, want %q", test.expression, got, test.want)
			}
		})
	}
}

func TestEvaluateSPDXUnknownIsDistinctAndNonBlocking(t *testing.T) {
	forbidden := map[string]struct{}{"GPL-3.0-only": {}}
	for _, expression := range []string{"", "NOASSERTION", "GPL-3.0-only OR LicenseRef-Internal", "MIT AND LicenseRef-Internal", "MIT AND"} {
		if got := EvaluateSPDX(expression, forbidden); got != LicenceUnknown {
			t.Fatalf("EvaluateSPDX(%q) = %q, want unknown", expression, got)
		}
	}
}

func TestCandidateOutcomeSeparatesDirectClosureAndPackageProhibition(t *testing.T) {
	entries := []CandidatePackageEvidence{
		{Kind: "formula", Identity: "homebrew/core/direct", Direct: true, LicenceExpression: stringPointer("MIT")},
		{Kind: "formula", Identity: "homebrew/core/dependency", Direct: false, ClosureDepth: 1, LicenceExpression: stringPointer("GPL-3.0-only")},
		{Kind: "formula", Identity: "homebrew/core/unknown", Direct: false, ClosureDepth: 2},
	}
	result := EvaluateCandidate(entries, true, map[string]struct{}{"GPL-3.0-only": {}}, map[PackageKey]struct{}{})
	if result.Blocked || len(result.DirectViolations) != 0 || len(result.ClosureViolations) != 1 || len(result.CoverageGaps) != 1 {
		t.Fatalf("unexpected closure result: %#v", result)
	}
	result = EvaluateCandidate(entries, true, map[string]struct{}{}, map[PackageKey]struct{}{{Kind: "formula", Identity: "homebrew/core/direct"}: {}})
	if !result.Blocked || len(result.DirectViolations) != 1 {
		t.Fatalf("direct forbidden package did not block independently: %#v", result)
	}
}

func stringPointer(value string) *string { return &value }
