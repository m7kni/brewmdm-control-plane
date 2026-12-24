package posture

import (
	"sort"
	"time"
)

// AppliedPolicy names one check policy and the revision a verdict used.
type AppliedPolicy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision int    `json:"revision"`
}

// CheckPolicyRef is one assigned check policy as the evaluator reads it: the
// policy, its current revision and the checks that revision requires.
type CheckPolicyRef struct {
	AppliedPolicy
	RuleIDs               []string
	RestrictedBundleIDs   []string
	GraceDays             int
	NotifyUserDuringGrace bool
	OSVersionBounds
	minimumSince, maximumSince time.Time
}

// IndexCheckPolicies builds the response-level table of the check policies
// the devices were evaluated under (each once, by name then id) and sets every
// device's PolicyRefs to indexes into it. With withSources each rule's
// SourceRefs are set too; the fleet read leaves them empty so its size does not
// grow with devices times overlapping policies times rules. It changes the
// devices in place.
func IndexCheckPolicies(devices []Device, withSources bool) []AppliedPolicy {
	known := map[string]AppliedPolicy{}
	for _, device := range devices {
		for _, applied := range device.Verdict.AppliedPolicies {
			known[applied.ID] = applied
		}
	}
	table := make([]AppliedPolicy, 0, len(known))
	for _, applied := range known {
		table = append(table, applied)
	}
	sort.Slice(table, func(i, j int) bool {
		if table[i].Name != table[j].Name {
			return table[i].Name < table[j].Name
		}
		return table[i].ID < table[j].ID
	})
	index := make(map[string]int, len(table))
	for i, applied := range table {
		index[applied.ID] = i
	}
	for d := range devices {
		verdict := &devices[d].Verdict
		verdict.PolicyRefs = make([]int, 0, len(verdict.AppliedPolicies))
		for _, applied := range verdict.AppliedPolicies {
			verdict.PolicyRefs = append(verdict.PolicyRefs, index[applied.ID])
		}
		for r := range verdict.Rules {
			verdict.Rules[r].SourceRefs = []int{}
			if !withSources {
				continue
			}
			for _, id := range verdict.Rules[r].Sources {
				verdict.Rules[r].SourceRefs = append(verdict.Rules[r].SourceRefs, index[id])
			}
		}
	}
	return table
}

func sourcesOf(rule Rule) []string {
	return append([]string{}, rule.Sources...)
}

// ScopePolicy narrows a platform policy to the checks the device's assigned
// check policies require. With no assigned policy the platform default (every
// check) stands. Overlapping policies give the union of their checks: each
// check appears once, with every policy that requires it as a source. A
// reference to a check the platform no longer has is ignored; if nothing is
// left the platform default stands, so a device is never left with no checks
// by a stale policy.
func ScopePolicy(policy Policy, refs []CheckPolicyRef) Policy {
	if len(refs) == 0 {
		return policy
	}
	offered := authoredChecks(policy)
	ordered := append([]CheckPolicyRef{}, refs...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Name != ordered[j].Name {
			return ordered[i].Name < ordered[j].Name
		}
		return ordered[i].ID < ordered[j].ID
	})
	sources := map[string][]string{}
	grace := map[string]int{}
	graceNotices := map[string]*AppliedPolicy{}
	var osBounds OSVersionBounds
	var fixedOSPolicies []CheckPolicyRef
	var alsoRequiresCurrency bool
	restrictedBundleIDs := map[string]bool{}
	applied := make([]AppliedPolicy, 0, len(ordered))
	for _, ref := range ordered {
		applied = append(applied, ref.AppliedPolicy)
		seen := map[string]bool{}
		for _, ruleID := range ref.RuleIDs {
			if seen[ruleID] || !offered.RuleKnown(ruleID) {
				continue
			}
			seen[ruleID] = true
			// The shortest grace wins when more than one policy requires a check.
			if len(sources[ruleID]) == 0 || ref.GraceDays < grace[ruleID] {
				grace[ruleID] = ref.GraceDays
				delete(graceNotices, ruleID)
			}
			// Among tied shortest policies, the first opted-in policy wins.
			if ref.GraceDays > 0 && ref.GraceDays == grace[ruleID] && ref.NotifyUserDuringGrace && graceNotices[ruleID] == nil {
				chosen := ref.AppliedPolicy
				graceNotices[ruleID] = &chosen
			}
			sources[ruleID] = append(sources[ruleID], ref.ID)
			if ruleID == restrictedAppsRule.ID {
				for _, id := range ref.RestrictedBundleIDs {
					restrictedBundleIDs[id] = true
				}
			}
			if ruleID == osCurrentRule {
				osBounds = osBounds.intersect(ref.OSVersionBounds)
				if ref.MinimumOSVersion != "" && ref.GraceDays > 0 {
					fixedOSPolicies = append(fixedOSPolicies, ref)
				}
				alsoRequiresCurrency = alsoRequiresCurrency || ref.MinimumOSVersion == ""
			}
		}
	}
	rules := make([]Rule, 0, len(offered.Rules))
	for _, rule := range offered.Rules {
		if from, ok := sources[rule.ID]; ok {
			rule.Sources = from
			rule.graceDays = grace[rule.ID]
			rule.graceNoticePolicy = graceNotices[rule.ID]
			if rule.ID == restrictedAppsRule.ID {
				rule.restrictedBundleIDs = restrictedBundleIDs
				rule.graceDays = 0
			}
			if rule.ID == osCurrentRule {
				rule.osBounds = osBounds
				rule.fixedOSPolicies = fixedOSPolicies
				rule.alsoRequiresOSCurrency = alsoRequiresCurrency && osBounds.MinimumOSVersion != ""
			}
			rules = append(rules, rule)
		}
	}
	if len(rules) == 0 {
		return policy
	}
	policy.Rules = rules
	policy.Applied = applied
	return policy
}
