package groups

import (
	"strings"

	"github.com/google/uuid"
)

// costlyFact reports a fact whose reading takes many rows, or a large
// document, for each device.
func costlyFact(fact string) bool {
	switch fact {
	case "installed_package", "installed_cask", "installed_app", "open_vulnerability", "posture_verdict", "posture_rule":
		return true
	}
	return strings.HasPrefix(fact, "ddm.")
}

// undecidedFact is no fact that a rule can name, so it is always unknown.
const undecidedFact = "undecided"

// withoutFacts replaces each predicate on an omitted fact by one that is
// always unknown.
func withoutFacts(rule Rule, omit func(string) bool) Rule {
	children := func(rules []Rule) []Rule {
		if rules == nil {
			return nil
		}
		result := make([]Rule, len(rules))
		for index, child := range rules {
			result[index] = withoutFacts(child, omit)
		}
		return result
	}
	switch {
	case rule.Predicate != nil:
		if omit(rule.Predicate.Fact) {
			return Rule{Predicate: &Predicate{Fact: undecidedFact}}
		}
		return rule
	case rule.Not != nil:
		child := withoutFacts(*rule.Not, omit)
		return Rule{Not: &child}
	}
	return Rule{All: children(rule.All), Any: children(rule.Any)}
}

// verdictsInStages reads costly facts only for the subjects that the rule's
// other facts leave undecided. A rule is decided the same way once more of its
// facts are known: an unknown fact makes the result unknown, or has no part in
// it. A read with a maximum age or a deadline has one stage, because each fact
// that it reads can bring the deadline forward.
func verdictsInStages(rule Rule, options []verdictReadOptions, read func(Rule, verdictReadOptions) (map[uuid.UUID]Verdict, bool, error)) (map[uuid.UUID]Verdict, bool, error) {
	var opts verdictReadOptions
	if len(options) > 0 {
		opts = options[0]
	}
	if opts.maximumAge > 0 || opts.validUntil != nil {
		return read(rule, opts)
	}

	// Read complete status reports last. Even inventory or posture alone
	// can decide a rule before we need to decode its status documents.
	typed := func(fact string) bool { return strings.HasPrefix(fact, "ddm.") }
	ordinary := ruleUsesFact(rule, func(p Predicate) bool { return !costlyFact(p.Fact) })
	inventory := ruleUsesFact(rule, func(p Predicate) bool { return costlyFact(p.Fact) && !typed(p.Fact) })
	reports := ruleUsesTypedFacts(rule)
	var stages []Rule
	if ordinary && (inventory || reports) {
		stages = append(stages, withoutFacts(rule, costlyFact))
	}
	if inventory && reports {
		stages = append(stages, withoutFacts(rule, typed))
	}

	var decided map[uuid.UUID]Verdict
	for _, stage := range stages {
		first := opts
		first.unknownReasons = nil
		verdicts, ready, err := read(stage, first)
		if err != nil || !ready {
			return nil, ready, err
		}
		if decided == nil {
			decided = make(map[uuid.UUID]Verdict, len(verdicts))
		}
		opts.subjects = []uuid.UUID{}
		for id, verdict := range verdicts {
			if verdict == VerdictUnknown {
				opts.subjects = append(opts.subjects, id)
			} else {
				decided[id] = verdict
			}
		}
		if len(opts.subjects) == 0 {
			return decided, true, nil
		}
	}
	rest, ready, err := read(rule, opts)
	if err != nil || !ready || decided == nil {
		return rest, ready, err
	}
	for id, verdict := range rest {
		decided[id] = verdict
	}
	return decided, true, nil
}
