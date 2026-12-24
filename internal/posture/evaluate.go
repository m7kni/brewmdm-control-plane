// Package posture evaluates a device's security posture against a versioned
// rule set built from already-collected, typed device facts. It is
// platform-generic: a platform supplies its policy (the rules) and maps its
// own facts into observations; the evaluator decides freshness, conflicts,
// exceptions and the device verdict. A verdict is a local read: nothing here
// sends a command, changes a device or asserts anything to another service.
package posture

import (
	"sort"
	"time"
)

// State is a device verdict.
type State string

const (
	StateCompliant    State = "compliant"
	StateNonCompliant State = "non-compliant"
	StateStale        State = "stale"
	StateUnknown      State = "unknown"
	// StateEvaluationError means BrewMDM could not evaluate the device: one of
	// its inputs could not be read. It is never compliant and never decisive:
	// it says nothing about the device's controls, only that no verdict exists.
	StateEvaluationError State = "evaluation-error"
)

// RuleState is one rule's result. Excepted is never a claim that the control
// is in place: an owner exception set the rule aside until it expires.
type RuleState string

const (
	RuleCompliant    RuleState = "compliant"
	RuleNonCompliant RuleState = "non-compliant"
	RuleStale        RuleState = "stale"
	RuleUnknown      RuleState = "unknown"
	RuleExcepted     RuleState = "excepted"
	// RuleNotApplicable means the platform's own schema does not offer the
	// report this rule rests on for the device's enrolment, so the rule says
	// nothing about the device. It is neither a pass nor a gap.
	RuleNotApplicable RuleState = "not-applicable"
	// RuleUnsupported means BrewMDM does not collect the fact for this rule.
	// It is not assessed, unlike a supported rule missing this device's evidence.
	RuleUnsupported RuleState = "unsupported"
	// RuleSwitchedOff means the rule is switched off across its whole policy,
	// by an Owner or because it ships off. It is never evidence of compliance:
	// the rule is simply not assessed, and a device with no assessed rule stays
	// unknown.
	RuleSwitchedOff RuleState = "switched-off"
	// RuleEvaluationError means the rule's inputs could not be read, so the
	// rule was not evaluated. It is never a pass and never a waiver.
	RuleEvaluationError RuleState = "evaluation-error"
)

// Reason names why a rule or device has its state. It is machine-readable;
// the console words it.
type Reason string

const (
	ReasonSatisfied        Reason = "satisfied"
	ReasonValueMismatch    Reason = "value-mismatch"
	ReasonGracePeriod      Reason = "grace-period"
	ReasonFactStale        Reason = "fact-stale"
	ReasonFactMissing      Reason = "fact-missing"
	ReasonFactInvalid      Reason = "fact-invalid"
	ReasonFactNotCollected Reason = "fact-not-collected"
	ReasonSourceConflict   Reason = "source-conflict"
	ReasonExcepted         Reason = "excepted"
	ReasonDeviceOffline    Reason = "device-offline"
	ReasonNeverSeen        Reason = "never-seen"
	ReasonNotApplicable    Reason = "not-applicable"
	ReasonSwitchedOff      Reason = "switched-off"
	// ReasonReferenceMissing: the fact is judged against a reference (for OS
	// currency, the latest catalogue release less the update delay) that is
	// not available, so the rule cannot pass.
	ReasonReferenceMissing Reason = "reference-missing"
	// ReasonEvaluationFailed: the device's inputs could not be read, so no
	// rule was evaluated.
	ReasonEvaluationFailed Reason = "evaluation-failed"
)

// Expectation is what a rule requires of its fact. Only the boolean form is
// needed by the policies that exist; a new form is added with its policy.
type Expectation string

const ExpectTrue Expectation = "true"

// Rule is one versioned requirement. Collected is false when BrewMDM has no
// fact source for it yet: such a rule is unsupported and never assessed.
type Rule struct {
	ID        string      `json:"id"`
	Name      string      `json:"name,omitempty"`
	Fact      string      `json:"fact"`
	Expect    Expectation `json:"expect"`
	Collected bool        `json:"collected"`
	// Gate names the generated Apple schema key the rule's fact comes from. A
	// device whose enrolment the schema refuses that key for has the rule
	// marked not applicable. Nil means the rule always applies. It is
	// evaluator input, never part of the wire shape. A rule with no collected
	// fact has no gate: an unassessed gap is never not-applicable.
	Gate *Gate `json:"-"`
	// SwitchedOff is the policy-wide switch position, read with the verdict. A
	// policy's own rule definitions never set it; a read applies the switches.
	SwitchedOff bool `json:"switchedOff"`
	// AuthoredOnly marks a check available only in an assigned check policy.
	AuthoredOnly        bool `json:"authoredOnly,omitempty"`
	restrictedBundleIDs map[string]bool
	// DefaultOff marks a rule that ships switched off: it is off until an Owner
	// switches it on. Every other rule is on until an Owner switches it off. It
	// is evaluator input, never part of the wire shape.
	DefaultOff bool `json:"-"`
	// Sources names the check policies that require this rule for the device
	// being evaluated. Empty means the platform default requires it. It is
	// evaluator input and verdict output only, never part of the policy's wire
	// shape.
	Sources []string `json:"-"`
	// Scoped os-current may replace or supplement the catalogue requirement.
	osBounds               OSVersionBounds
	alsoRequiresOSCurrency bool
	catalogueMinimumOS     string
	graceDays              int
	graceNoticePolicy      *AppliedPolicy
	fixedOSPolicies        []CheckPolicyRef
}

// Policy is an immutable rule set for one platform. A change to the rules is a
// new Version.
type Policy struct {
	ID       string `json:"id"`
	Platform string `json:"platform"`
	Version  int    `json:"version"`
	Rules    []Rule `json:"rules"`
	// Applied lists the check policies (with the revision of each) that scoped
	// Rules for the device being evaluated. Empty means the platform default.
	Applied []AppliedPolicy `json:"-"`
}

// Observation is one source's report of one fact. Valid false means the
// source reported the fact but its value could not be read as the fact's
// type; Value is meaningful only when Valid.
type Observation struct {
	Fact          string
	Source        string
	ObservedAt    time.Time
	Valid         bool
	Value         bool
	OSVersion     string // The version compared by a configured os-current check.
	restrictedApp *RestrictedApp
	// Current marks a value the server derived at evaluation from a stored
	// record judged against its own bound (an agent's last activity against
	// the liveness bound, for example). The fact-age bound does not make it
	// stale; ObservedAt still names the record's time as evidence.
	Current bool
	// failureSince overrides ObservedAt for a derived value that only
	// became a failure after the underlying record was observed.
	failureSince time.Time
	// ExpiresAt overrides the generic fact-age bound for bounded derived facts.
	// A Current observation without an expiry is tied to a live reference.
	ExpiresAt *time.Time
}

// Exception scopes. A device exception names one device enrolment; a cohort
// exception names one device group and pins the group revision current at
// grant time. It applies to each device that is a member of that pinned
// revision, and only while the pinned revision is still the group's current
// revision when the verdict is read.
const (
	ScopeDevice = "device"
	ScopeCohort = "cohort"
)

// Exception sets one rule aside until ExpiresAt, for one device or for a
// cohort the device belongs to. It carries no fact value and no free text.
type Exception struct {
	ID        string
	RuleID    string
	GrantedAt time.Time
	ExpiresAt time.Time
	// Scope is ScopeDevice (or empty, which means the same) or ScopeCohort;
	// GroupID names the cohort's device group and is empty for a device
	// exception.
	Scope   string
	GroupID string
}

// Subject is everything the evaluator knows about one device.
type Subject struct {
	LastSeenAt   *time.Time
	Observations []Observation
	Exceptions   []Exception
	// NotApplicable lists the rules whose schema gate refuses this device's
	// enrolment (see NotApplicableRules).
	NotApplicable []string
	// ReferenceMissing lists the rules whose fact is judged against a
	// reference that is not available for this device. Such a rule is unknown
	// unless it is unsupported, switched off, not applicable or excepted.
	ReferenceMissing []string
	// EvaluationErrors lists the rules whose inputs (a fact's source or the
	// schema gate) could not be read for this device. Such a rule is an
	// evaluation error unless it is unsupported or switched off; an evaluation
	// error is never a pass, never not-applicable and never waived.
	EvaluationErrors []string
	// FirstFailures records the current failure episode by rule, including
	// episodes temporarily obscured by stale evidence or an exception.
	FirstFailures map[string]time.Time
}

// Limits are the freshness bounds in force: the Device compliance settings,
// whose shipped defaults and bounds are the posture limits file's.
type Limits struct {
	FactMaxAge          time.Duration
	OfflineNonCompliant time.Duration
}

// Evidence is the observation a rule result rests on.
type Evidence struct {
	Source     string     `json:"source"`
	ObservedAt time.Time  `json:"observedAt"`
	AgeSeconds int64      `json:"ageSeconds"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	// Observed is the reported value, or nil when the report was unreadable.
	Observed      *bool          `json:"observed"`
	OSVersion     string         `json:"osVersion,omitempty"`
	RestrictedApp *RestrictedApp `json:"restrictedApp,omitempty"`
}

// ExceptionRef names the exception a rule result honoured and its scope.
// GroupID is the cohort's device group, nil for a device exception.
type ExceptionRef struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expiresAt"`
	Scope     string    `json:"scope"`
	GroupID   *string   `json:"groupId"`
}

// RuleResult is one rule's verdict with every observation it weighed.
type RuleResult struct {
	RuleID    string        `json:"ruleId"`
	Fact      string        `json:"fact"`
	Expected  Expectation   `json:"expected"`
	State     RuleState     `json:"state"`
	Reason    Reason        `json:"reason"`
	Evidence  []Evidence    `json:"evidence"`
	Exception *ExceptionRef `json:"exception"`
	OSVersionBounds
	CatalogueMinimumOSVersion string     `json:"catalogueMinimumOSVersion,omitempty"`
	GraceEndsAt               *time.Time `json:"graceEndsAt,omitempty"`
	firstFailedAt             time.Time
	graceNoticePolicy         *AppliedPolicy
	ruleName                  string
	failedAt                  time.Time
	// Sources lists the ids of the check policies that require the rule for
	// this device; empty means the platform default requires it. Each rule
	// appears once however many policies require it. It is in-memory only: the
	// wire carries SourceRefs.
	Sources []string `json:"-"`
	// SourceRefs are the wire form of Sources: indexes into the response's
	// checkPolicies table, filled by the device read. The fleet response has no
	// such member (see FleetRuleResult).
	SourceRefs []int `json:"sources"`
}

// Verdict is one device's evaluated posture.
type Verdict struct {
	State         State        `json:"state"`
	Reason        Reason       `json:"reason"`
	PolicyID      string       `json:"policyId"`
	PolicyVersion int          `json:"policyVersion"`
	EvaluatedAt   time.Time    `json:"evaluatedAt"`
	LastSeenAt    *time.Time   `json:"lastSeenAt"`
	Rules         []RuleResult `json:"rules"`
	// AppliedPolicies records the check policies and revisions this verdict
	// was evaluated under. Empty means the platform default (every check).
	AppliedPolicies []AppliedPolicy `json:"-"`
	// PolicyRefs are the wire form of AppliedPolicies: indexes into the
	// response's checkPolicies table, so each policy's name and revision cross
	// the wire once per response, not once per device.
	PolicyRefs []int `json:"appliedPolicies"`
}

// Evaluate is pure: the same policy, subject, time and limits always give the
// same verdict. now is the database clock of the read that gathered subject.
func Evaluate(policy Policy, subject Subject, now time.Time, limits Limits) Verdict {
	verdict := Verdict{PolicyID: policy.ID, PolicyVersion: policy.Version, EvaluatedAt: now.UTC(), Rules: make([]RuleResult, 0, len(policy.Rules)), AppliedPolicies: append([]AppliedPolicy{}, policy.Applied...), PolicyRefs: []int{}}
	if subject.LastSeenAt != nil {
		seen := subject.LastSeenAt.UTC()
		verdict.LastSeenAt = &seen
	}
	byFact := map[string][]Observation{}
	for _, observation := range subject.Observations {
		if !observation.ObservedAt.After(now) {
			byFact[observation.Fact] = append(byFact[observation.Fact], observation)
		}
	}
	inapplicable, referenceMissing := map[string]bool{}, map[string]bool{}
	for _, ruleID := range subject.NotApplicable {
		inapplicable[ruleID] = true
	}
	for _, ruleID := range subject.ReferenceMissing {
		referenceMissing[ruleID] = true
	}
	failed := map[string]bool{}
	for _, ruleID := range subject.EvaluationErrors {
		failed[ruleID] = true
	}
	for _, rule := range policy.Rules {
		if failed[rule.ID] && rule.Collected && !rule.SwitchedOff {
			// A readable fresh report that proves the rule fails still decides
			// it, unless an exception is in force (no waiver is applied to a
			// rule whose inputs failed). Anything else is an evaluation error.
			// The evidence that was read is shown either way.
			read := evaluateRule(rule, byFact[rule.Fact], false, now, limits)
			if read.State != RuleNonCompliant || activeException(subject.Exceptions, rule.ID, now) != nil {
				read.State, read.Reason, read.Exception = RuleEvaluationError, ReasonEvaluationFailed, nil
			}
			applyGrace(rule, &read, read, subject.FirstFailures[rule.ID], now)
			if read.Reason == ReasonGracePeriod {
				read.graceNoticePolicy = rule.graceNoticePolicy
			}
			read.Sources, read.SourceRefs = sourcesOf(rule), []int{}
			verdict.Rules = append(verdict.Rules, read)
			continue
		}
		result := evaluateRule(rule, byFact[rule.Fact], inapplicable[rule.ID], now, limits)
		// A fresh failure against a fixed bound still decides an overlapping
		// os-current check when the catalogue part has no reference.
		fixedFailure := rule.alsoRequiresOSCurrency && result.State == RuleNonCompliant
		if referenceMissing[rule.ID] && !fixedFailure && (result.State == RuleCompliant || result.State == RuleNonCompliant || result.State == RuleStale || result.State == RuleUnknown) {
			result.State, result.Reason = RuleUnknown, ReasonReferenceMissing
		}
		underlying := result
		if result.State != RuleSwitchedOff && result.State != RuleNotApplicable && result.State != RuleUnsupported {
			if exception := activeException(subject.Exceptions, rule.ID, now); exception != nil {
				result.State, result.Reason, result.Exception = RuleExcepted, ReasonExcepted, exception
			}
		}
		applyGrace(rule, &result, underlying, subject.FirstFailures[rule.ID], now)
		result.graceNoticePolicy = rule.graceNoticePolicy
		result.Sources, result.SourceRefs = sourcesOf(rule), []int{}
		verdict.Rules = append(verdict.Rules, result)
	}
	verdict.State, verdict.Reason = aggregate(verdict.Rules, subject.LastSeenAt, now, limits)
	return verdict
}

// activeException returns the exception in force for the rule at now. When
// several are, the one that runs longest is shown; on a tie a device exception
// is shown before a cohort one, then the lower id, so the choice is stable.
// An exception with no known scope, or a cohort exception with no group, is
// never honoured.
func activeException(exceptions []Exception, ruleID string, now time.Time) *ExceptionRef {
	var chosen *ExceptionRef
	for _, exception := range exceptions {
		if exception.RuleID != ruleID || exception.GrantedAt.After(now) || !exception.ExpiresAt.After(now) {
			continue
		}
		candidate := &ExceptionRef{ID: exception.ID, ExpiresAt: exception.ExpiresAt.UTC(), Scope: exception.Scope}
		switch exception.Scope {
		case "", ScopeDevice:
			// The zero scope is a device exception, the only kind there was.
			if exception.GroupID != "" {
				continue
			}
			candidate.Scope = ScopeDevice
		case ScopeCohort:
			if exception.GroupID == "" {
				continue
			}
			group := exception.GroupID
			candidate.GroupID = &group
		default:
			continue
		}
		if chosen == nil || candidate.ExpiresAt.After(chosen.ExpiresAt) || (candidate.ExpiresAt.Equal(chosen.ExpiresAt) && preferred(*candidate, *chosen)) {
			chosen = candidate
		}
	}
	return chosen
}

func preferred(candidate, chosen ExceptionRef) bool {
	if candidate.Scope != chosen.Scope {
		return candidate.Scope == ScopeDevice
	}
	return candidate.ID < chosen.ID
}

func evaluateRule(rule Rule, observations []Observation, notApplicable bool, now time.Time, limits Limits) RuleResult {
	result := RuleResult{RuleID: rule.ID, ruleName: rule.Name, Fact: rule.Fact, Expected: rule.Expect, Evidence: evidenceOf(observations, now, limits),
		OSVersionBounds: rule.osBounds, CatalogueMinimumOSVersion: rule.catalogueMinimumOS}
	// A rule that is switched off is not assessed on any device, so it
	// outranks everything else: it is shown as switched off, never as a pass,
	// a gap or a waiver. Its evidence still shows what was observed.
	if rule.SwitchedOff {
		result.State, result.Reason = RuleSwitchedOff, ReasonSwitchedOff
		return result
	}
	// A rule that does not apply has nothing to set aside, so it outranks an
	// exception: the verdict never claims a control was waived that was never
	// required.
	if notApplicable {
		result.State, result.Reason = RuleNotApplicable, ReasonNotApplicable
		return result
	}
	if !rule.Collected {
		result.State, result.Reason = RuleUnsupported, ReasonFactNotCollected
		return result
	}
	if len(observations) == 0 {
		result.State, result.Reason = RuleUnknown, ReasonFactMissing
		return result
	}
	if rule.ID == restrictedAppsRule.ID && now.Sub(observations[0].ObservedAt) > limits.FactMaxAge {
		result.State, result.Reason = RuleUnknown, ReasonFactStale
		return result
	}
	var fresh, stale []Observation
	freshUnreadable := false
	var latestBlocker time.Time
	newestBySource := make(map[string]time.Time)
	for _, observation := range observations {
		if observation.ObservedAt.After(newestBySource[observation.Source]) {
			newestBySource[observation.Source] = observation.ObservedAt
		}
		if (!observation.Valid || !satisfies(rule.Expect, observation.Value)) && observation.ObservedAt.After(latestBlocker) {
			latestBlocker = observation.ObservedAt
		}
	}
	for _, observation := range observations {
		if observation.ObservedAt.Before(newestBySource[observation.Source]) {
			continue
		}
		expiry := observationExpiry(observation, limits)
		isFresh := expiry == nil || !now.After(*expiry)
		switch {
		case !observation.Valid:
			// A fresh report that cannot be read is an incomplete report: it
			// can never let another source's value pass the rule.
			freshUnreadable = freshUnreadable || isFresh
		case isFresh:
			fresh = append(fresh, observation)
		default:
			stale = append(stale, observation)
		}
	}
	switch {
	case freshUnreadable:
		result.State, result.Reason = RuleUnknown, ReasonFactInvalid
	case len(fresh) > 0:
		satisfied, failed := 0, 0
		for _, observation := range fresh {
			if satisfies(rule.Expect, observation.Value) {
				satisfied++
			} else {
				failed++
				at := observation.ObservedAt
				if !observation.failureSince.IsZero() {
					at = observation.failureSince
				}
				if result.failedAt.IsZero() || at.Before(result.failedAt) {
					result.failedAt = at
				}
			}
		}
		switch {
		case satisfied > 0 && failed > 0:
			result.State, result.Reason = RuleUnknown, ReasonSourceConflict
		case failed > 0:
			result.State, result.Reason = RuleNonCompliant, ReasonValueMismatch
		default:
			// Fresh evidence which only predates a newer failed or unreadable
			// observation cannot prove the fact now.
			result.State, result.Reason = RuleStale, ReasonFactStale
			for _, observation := range fresh {
				if !observation.ObservedAt.Before(latestBlocker) {
					result.State, result.Reason = RuleCompliant, ReasonSatisfied
					break
				}
			}
		}
	case len(stale) > 0:
		result.State, result.Reason = RuleStale, ReasonFactStale
	default:
		result.State, result.Reason = RuleUnknown, ReasonFactInvalid
	}
	return result
}

func satisfies(expect Expectation, value bool) bool {
	return expect == ExpectTrue && value
}

func age(observedAt, now time.Time) time.Duration {
	if observedAt.After(now) {
		return 0
	}
	return now.Sub(observedAt)
}

func observationExpiry(observation Observation, limits Limits) *time.Time {
	if observation.ExpiresAt != nil {
		return observation.ExpiresAt
	}
	if observation.Current {
		return nil
	}
	expires := observation.ObservedAt.Add(limits.FactMaxAge).UTC()
	return &expires
}

func evidenceOf(observations []Observation, now time.Time, limits Limits) []Evidence {
	evidence := make([]Evidence, 0, len(observations))
	for _, observation := range observations {
		item := Evidence{Source: observation.Source, ObservedAt: observation.ObservedAt.UTC(), AgeSeconds: int64(age(observation.ObservedAt, now) / time.Second), ExpiresAt: observationExpiry(observation, limits)}
		if observation.Valid {
			value := observation.Value
			item.Observed = &value
			item.OSVersion = observation.OSVersion
			item.RestrictedApp = observation.restrictedApp
		}
		evidence = append(evidence, item)
	}
	sort.SliceStable(evidence, func(i, j int) bool {
		if evidence[i].Source != evidence[j].Source {
			return evidence[i].Source < evidence[j].Source
		}
		return evidence[i].ObservedAt.After(evidence[j].ObservedAt)
	})
	return evidence
}

// aggregate orders the device verdict: offline beyond the bound is
// non-compliant whatever the facts say; then any failed rule; then any rule
// that could not be evaluated; then any stale rule; then any unknown rule.
// Unsupported, not-applicable and switched-off rules do not count as assessed.
// A device with no assessed rules stays unknown. A compliant device with any
// excepted or switched-off rule carries that reason so it is never shown as
// plain compliance.
func aggregate(rules []RuleResult, lastSeen *time.Time, now time.Time, limits Limits) (State, Reason) {
	if lastSeen == nil {
		return StateUnknown, ReasonNeverSeen
	}
	if age(*lastSeen, now) > limits.OfflineNonCompliant {
		return StateNonCompliant, ReasonDeviceOffline
	}
	assessed, switchedOff, unsupported := 0, false, false
	for _, rule := range rules {
		switch rule.State {
		case RuleSwitchedOff:
			switchedOff = true
		case RuleUnsupported:
			unsupported = true
		case RuleNotApplicable:
		default:
			assessed++
		}
	}
	if assessed == 0 {
		switch {
		case switchedOff:
			return StateUnknown, ReasonSwitchedOff
		case unsupported:
			return StateUnknown, ReasonFactNotCollected
		default:
			return StateUnknown, ReasonNotApplicable
		}
	}
	state, reason := StateCompliant, ReasonSatisfied
	rank := func(candidate State) int {
		switch candidate {
		case StateNonCompliant:
			return 4
		case StateEvaluationError:
			return 3
		case StateStale:
			return 2
		case StateUnknown:
			return 1
		default:
			return 0
		}
	}
	for _, rule := range rules {
		var candidate State
		switch rule.State {
		case RuleNonCompliant:
			candidate = StateNonCompliant
		case RuleEvaluationError:
			candidate = StateEvaluationError
		case RuleStale:
			candidate = StateStale
		case RuleUnknown:
			candidate = StateUnknown
		default:
			continue
		}
		if rank(candidate) > rank(state) {
			state, reason = candidate, rule.Reason
		}
	}
	// Compliant only because a rule is set aside is not plain compliance. An
	// exception on this device is the stronger caveat, so it is named first.
	if state == StateCompliant {
		for _, rule := range rules {
			if rule.State == RuleExcepted {
				return StateCompliant, ReasonExcepted
			}
		}
		if switchedOff {
			return StateCompliant, ReasonSwitchedOff
		}
	}
	return state, reason
}
