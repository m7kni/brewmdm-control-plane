package benchmark

import (
	"errors"
	"strconv"
)

// ErrRefused is the one error class of an import. Every refusal refuses the
// whole candidate: there is no partial result, implicit addition, downgrade
// or fallback.
var ErrRefused = errors.New("benchmark candidate refused")

// Refusal codes. Each names what failed, never the input that failed it.
const (
	RefusedCandidateFormat    = "candidate-format"
	RefusedCandidateEncoding  = "candidate-encoding"
	RefusedSourceMismatch     = "source-mismatch"
	RefusedBaselineMismatch   = "baseline-mismatch"
	RefusedScopeUnsupported   = "scope-unsupported"
	RefusedRuleIdentifier     = "rule-identifier"
	RefusedRuleDuplicate      = "rule-duplicate"
	RefusedRuleUnowned        = "rule-unowned"
	RefusedRuleMissing        = "rule-missing"
	RefusedMembershipMismatch = "membership-mismatch"
	RefusedRuleMoved          = "rule-moved"
	RefusedRuleChanged        = "rule-changed"
	RefusedCheckMismatch      = "check-mismatch"
	RefusedReviewInvalid      = "review-invalid"
	RefusedConsumerDrift      = "consumer-drift"
	RefusedPostureBinding     = "posture-binding-invalid"
	RefusedConfiguration      = "configuration-invalid"
	RefusedSettingOnly        = "setting-without-evidence"
	RefusedDisposition        = "disposition-mismatch"
	RefusedConfigConflict     = "configuration-conflict"
	RefusedRevisionMismatch   = "revision-mismatch"
)

// Refusal says why a candidate was refused. Rule is a reviewed rule ID (from
// the BrewMDM review, never from the candidate); Index is the position of the
// offending candidate record when the candidate alone identifies it, or -1.
// Neither the message nor the fields carry candidate text, so excluded or
// arbitrary upstream content cannot be echoed through an error.
type Refusal struct {
	Code  string
	Rule  string
	Index int
}

func (refusal *Refusal) Error() string {
	message := ErrRefused.Error() + ": " + refusal.Code
	switch {
	case refusal.Rule != "":
		message += " (reviewed rule " + refusal.Rule + ")"
	case refusal.Index >= 0:
		message += " (candidate record " + strconv.Itoa(refusal.Index) + ")"
	}
	return message
}

// Is makes every refusal match ErrRefused.
func (refusal *Refusal) Is(target error) bool { return target == ErrRefused }

func refuse(code string) error { return &Refusal{Code: code, Index: -1} }

func refuseRule(code, reviewed string) error { return &Refusal{Code: code, Rule: reviewed, Index: -1} }

func refuseRecord(code string, index int) error { return &Refusal{Code: code, Index: index} }
