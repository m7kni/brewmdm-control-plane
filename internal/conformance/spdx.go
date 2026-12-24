// Package conformance evaluates observed package facts against active policy
// terms. It never grants endpoint admission authority.
package conformance

import "strings"

type LicenceOutcome string

const (
	LicencePermitted LicenceOutcome = "permitted"
	LicenceForbidden LicenceOutcome = "forbidden"
	LicenceUnknown   LicenceOutcome = "unknown"
)

type PackageKey struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
}

type CandidatePackageEvidence struct {
	Kind              string
	Identity          string
	Direct            bool
	ClosureDepth      uint64
	LicenceExpression *string
}

type Finding struct {
	Package PackageKey     `json:"package"`
	Outcome LicenceOutcome `json:"outcome"`
	Reason  string         `json:"reason"`
}

type CandidateResult struct {
	Blocked           bool      `json:"blocked"`
	DirectViolations  []Finding `json:"directViolations"`
	ClosureViolations []Finding `json:"closureViolations"`
	CoverageGaps      []Finding `json:"coverageGaps"`
}

func EvaluateCandidate(entries []CandidatePackageEvidence, closureComplete bool, forbiddenLicences map[string]struct{}, forbiddenPackages map[PackageKey]struct{}) CandidateResult {
	result := CandidateResult{DirectViolations: []Finding{}, ClosureViolations: []Finding{}, CoverageGaps: []Finding{}}
	for _, entry := range entries {
		key := PackageKey{Kind: entry.Kind, Identity: entry.Identity}
		if _, forbidden := forbiddenPackages[key]; forbidden {
			finding := Finding{Package: key, Outcome: LicenceForbidden, Reason: "package"}
			if entry.Direct {
				result.Blocked = true
				result.DirectViolations = append(result.DirectViolations, finding)
			} else {
				result.ClosureViolations = append(result.ClosureViolations, finding)
			}
		}
		outcome := LicenceUnknown
		if entry.LicenceExpression != nil {
			outcome = EvaluateSPDX(*entry.LicenceExpression, forbiddenLicences)
		}
		switch outcome {
		case LicenceForbidden:
			finding := Finding{Package: key, Outcome: outcome, Reason: "licence"}
			if entry.Direct {
				result.Blocked = true
				result.DirectViolations = append(result.DirectViolations, finding)
			} else {
				result.ClosureViolations = append(result.ClosureViolations, finding)
			}
		case LicenceUnknown:
			result.CoverageGaps = append(result.CoverageGaps, Finding{Package: key, Outcome: outcome, Reason: "licence-evidence"})
		}
	}
	if !closureComplete {
		result.CoverageGaps = append(result.CoverageGaps, Finding{Outcome: LicenceUnknown, Reason: "incomplete-closure"})
	}
	return result
}

func EvaluateSPDX(expression string, forbidden map[string]struct{}) LicenceOutcome {
	parser := spdxParser{tokens: tokenizeSPDX(expression), forbidden: forbidden}
	if len(parser.tokens) == 0 {
		return LicenceUnknown
	}
	result, ok := parser.parseOR()
	if !ok || parser.position != len(parser.tokens) {
		return LicenceUnknown
	}
	return result
}

type spdxParser struct {
	tokens    []string
	position  int
	forbidden map[string]struct{}
}

func (parser *spdxParser) parseOR() (LicenceOutcome, bool) {
	left, ok := parser.parseAND()
	if !ok {
		return LicenceUnknown, false
	}
	for parser.take("OR") {
		right, ok := parser.parseAND()
		if !ok {
			return LicenceUnknown, false
		}
		left = combineOR(left, right)
	}
	return left, true
}

func (parser *spdxParser) parseAND() (LicenceOutcome, bool) {
	left, ok := parser.parsePrimary()
	if !ok {
		return LicenceUnknown, false
	}
	for parser.take("AND") {
		right, ok := parser.parsePrimary()
		if !ok {
			return LicenceUnknown, false
		}
		left = combineAND(left, right)
	}
	return left, true
}

func (parser *spdxParser) parsePrimary() (LicenceOutcome, bool) {
	if parser.take("(") {
		value, ok := parser.parseOR()
		return value, ok && parser.take(")")
	}
	if parser.position >= len(parser.tokens) || !spdxIdentifier(parser.tokens[parser.position]) {
		return LicenceUnknown, false
	}
	identifier := parser.tokens[parser.position]
	parser.position++
	if identifier == "NOASSERTION" || identifier == "NONE" || strings.HasPrefix(identifier, "LicenseRef-") || strings.Contains(identifier, ":LicenseRef-") {
		return LicenceUnknown, true
	}
	value := LicencePermitted
	if _, denied := parser.forbidden[identifier]; denied {
		value = LicenceForbidden
	}
	if parser.take("WITH") {
		if parser.position >= len(parser.tokens) || !spdxIdentifier(parser.tokens[parser.position]) {
			return LicenceUnknown, false
		}
		parser.position++ // Exceptions never participate in forbidden-licence matching.
	}
	return value, true
}

func (parser *spdxParser) take(value string) bool {
	if parser.position < len(parser.tokens) && parser.tokens[parser.position] == value {
		parser.position++
		return true
	}
	return false
}

func combineOR(left, right LicenceOutcome) LicenceOutcome {
	if left == LicencePermitted || right == LicencePermitted {
		return LicencePermitted
	}
	if left == LicenceForbidden && right == LicenceForbidden {
		return LicenceForbidden
	}
	return LicenceUnknown
}

func combineAND(left, right LicenceOutcome) LicenceOutcome {
	if left == LicenceForbidden || right == LicenceForbidden {
		return LicenceForbidden
	}
	if left == LicenceUnknown || right == LicenceUnknown {
		return LicenceUnknown
	}
	return LicencePermitted
}

func tokenizeSPDX(value string) []string {
	var tokens []string
	start := -1
	flush := func(end int) {
		if start >= 0 {
			tokens = append(tokens, value[start:end])
			start = -1
		}
	}
	for index, char := range value {
		switch char {
		case ' ', '\t', '\n', '\r':
			flush(index)
		case '(', ')':
			flush(index)
			tokens = append(tokens, string(char))
		default:
			if start < 0 {
				start = index
			}
		}
	}
	flush(len(value))
	return tokens
}

func spdxIdentifier(value string) bool {
	if value == "" || value == "AND" || value == "OR" || value == "WITH" || value == "(" || value == ")" {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || strings.ContainsRune("-+._:", char) {
			continue
		}
		return false
	}
	return true
}
