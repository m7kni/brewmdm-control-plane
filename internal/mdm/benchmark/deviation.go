package benchmark

import "github.com/m7kni/brewmdm-control-plane/internal/posture"

// Evidence says what a rule's report rests on.
type Evidence string

const (
	// EvidenceVerdict: the exact posture rule result for the same enrolment,
	// shown unchanged with its state, reason, evidence and exception.
	EvidenceVerdict Evidence = "verdict"
	// EvidenceUnavailable: no verdict for the exact policy, version, rule and
	// fact of this enrolment. It is never compliance.
	EvidenceUnavailable Evidence = "unavailable"
	// EvidenceNotApplicable: the device is not a Mac on the macOS version the
	// revision was reviewed for, so no result counts for or against it.
	EvidenceNotApplicable Evidence = "not-applicable"
	// EvidenceCoverageGap: the rule is unsupported. It gets no verdict and no
	// exception, and stays visible.
	EvidenceCoverageGap Evidence = "coverage-gap"
)

// Why a mapped rule's evidence is unavailable.
const (
	UnavailableNoVerdict       = "no-verdict"
	UnavailableOtherEnrolment  = "other-enrolment"
	UnavailableOSVersion       = "os-version-unknown"
	UnavailablePolicyMismatch  = "policy-mismatch"
	UnavailableRuleAbsent      = "rule-absent"
	UnavailablePredicateChange = "predicate-mismatch"
)

// RuleReport is one benchmark rule for one enrolment. A deviation is the
// underlying posture result itself (for example non-compliant with
// value-mismatch); an excepted result stays a time-bounded waiver with its
// evidence, never a pass.
type RuleReport struct {
	ID          string              `json:"id"`
	Disposition Disposition         `json:"disposition"`
	Reason      Reason              `json:"reason"`
	Posture     *PostureBinding     `json:"posture"`
	Evidence    Evidence            `json:"evidence"`
	Unavailable string              `json:"unavailable,omitempty"`
	Result      *posture.RuleResult `json:"result"`
}

// Report is a revision's rules for one enrolment. It deliberately has no
// aggregate state: the posture verdict is the only device verdict, and a
// benchmark never claims whole-benchmark compliance.
type Report struct {
	Revision    string       `json:"revision"`
	EnrolmentID string       `json:"enrolmentId"`
	Rules       []RuleReport `json:"rules"`
}

// Report joins the revision to one enrolment's posture, as the posture
// service read it (device and cohort exceptions already applied there).
// device is nil when no verdict was read. A result is used only for the same
// enrolment, a Mac on the macOS version the revision was reviewed for, and the
// exact policy, version, rule and fact of the binding.
func (revision Revision) Report(enrolmentID string, device *posture.Device) Report {
	report := Report{Revision: revision.id, EnrolmentID: enrolmentID, Rules: make([]RuleReport, 0, len(revision.rules))}
	for _, rule := range revision.rules {
		line := RuleReport{ID: rule.ID, Disposition: rule.Disposition, Reason: rule.Reason}
		if rule.Posture == nil {
			line.Evidence = EvidenceCoverageGap
			report.Rules = append(report.Rules, line)
			continue
		}
		binding := *rule.Posture
		line.Posture = &binding
		line.Evidence, line.Unavailable, line.Result = join(binding, revision.document.Baseline, enrolmentID, device)
		report.Rules = append(report.Rules, line)
	}
	return report
}

func join(binding PostureBinding, baseline canonicalBaseline, enrolmentID string, device *posture.Device) (Evidence, string, *posture.RuleResult) {
	switch {
	case device == nil:
		return EvidenceUnavailable, UnavailableNoVerdict, nil
	case device.EnrolmentID != enrolmentID:
		return EvidenceUnavailable, UnavailableOtherEnrolment, nil
	}
	switch baseline.covers(device) {
	case coverageOther:
		return EvidenceNotApplicable, "", nil
	case coverageUnknown:
		return EvidenceUnavailable, UnavailableOSVersion, nil
	}
	switch {
	case device.Verdict.PolicyID != binding.PolicyID || device.Verdict.PolicyVersion != binding.PolicyVersion:
		return EvidenceUnavailable, UnavailablePolicyMismatch, nil
	}
	for _, result := range device.Verdict.Rules {
		if result.RuleID != binding.RuleID {
			continue
		}
		if result.Fact != binding.Fact {
			return EvidenceUnavailable, UnavailablePredicateChange, nil
		}
		shown := cloneResult(result)
		return EvidenceVerdict, "", &shown
	}
	return EvidenceUnavailable, UnavailableRuleAbsent, nil
}

func cloneResult(result posture.RuleResult) posture.RuleResult {
	evidence := make([]posture.Evidence, len(result.Evidence))
	for index, item := range result.Evidence {
		if item.Observed != nil {
			observed := *item.Observed
			item.Observed = &observed
		}
		evidence[index] = item
	}
	result.Evidence = evidence
	if result.Exception != nil {
		exception := *result.Exception
		if exception.GroupID != nil {
			group := *exception.GroupID
			exception.GroupID = &group
		}
		result.Exception = &exception
	}
	return result
}
