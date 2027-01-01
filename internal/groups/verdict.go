package groups

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// Verdict retains the existing rule evaluator's unknown value for callers that
// must distinguish a proven nonmember from an unavailable targeting fact.
type Verdict string

const (
	VerdictUnknown Verdict = "unknown"
	VerdictFalse   Verdict = "false"
	VerdictTrue    Verdict = "true"
)

func (rule Rule) Verdict(facts CurrentFacts) (Verdict, error) {
	canonical, err := CanonicalizeRule(rule)
	if err != nil {
		return VerdictUnknown, err
	}
	return canonicalVerdict(canonical, facts), nil
}

// canonicalVerdict evaluates a rule CanonicalizeRule returned, so a fleet
// evaluation validates its rule once rather than once per device.
func canonicalVerdict(canonical Rule, facts CurrentFacts) Verdict {
	switch matchRule(canonical, facts) {
	case matchTrue:
		return VerdictTrue
	case matchFalse:
		return VerdictFalse
	default:
		return VerdictUnknown
	}
}

// PreviewVerdictsTx evaluates the existing dynamic-rule language against the
// caller's database snapshot. It does not save a membership revision or start
// a transaction. An unavailable external snapshot fails the complete read.
func PreviewVerdictsTx(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time) (map[uuid.UUID]Verdict, bool, error) {
	if tx == nil || now.IsZero() {
		return nil, false, ErrUnavailable
	}
	canonical, err := CanonicalizeRule(rule)
	if err != nil {
		return nil, false, err
	}
	return (*Service)(nil).matchingEndpointVerdicts(ctx, tx, canonical, now)
}

// PreviewVerdictsUntilTx retains the earliest time-only validity boundary from
// the same evaluator and source snapshot, so a publisher cannot cross it while
// waiting for its final source fence.
func PreviewVerdictsUntilTx(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, maximumAge ...time.Duration) (map[uuid.UUID]Verdict, bool, time.Time, error) {
	canonical, err := CanonicalizeRule(rule)
	if err != nil || tx == nil {
		return nil, false, time.Time{}, ErrUnavailable
	}
	var until time.Time
	opts := verdictReadOptions{validUntil: &until}
	if len(maximumAge) > 0 {
		opts.maximumAge = maximumAge[0]
	}
	verdicts, ready, err := (*Service)(nil).matchingEndpointVerdicts(ctx, tx, canonical, now, opts)
	return verdicts, ready, until, err
}
func earlierBoundary(until *time.Time, candidate, now time.Time) {
	if candidate.After(now) && (until.IsZero() || candidate.Before(*until)) {
		*until = candidate
	}
}
func ruleValidityBoundary(rule Rule, facts CurrentFacts, lastSeen, enrolled, liveness, now time.Time, until *time.Time) {
	if rule.Predicate != nil {
		p := *rule.Predicate
		switch p.Fact {
		case "liveness":
			earlierBoundary(until, liveness, now)
		case "last_seen_age", "enrolment_age":
			seconds, err := strconv.ParseInt(p.Value, 10, 64)
			if err == nil && seconds <= int64((1<<63-1)/int64(time.Second))-1 {
				base := lastSeen
				if p.Fact == "enrolment_age" {
					base = enrolled
				}
				earlierBoundary(until, base.Add(time.Duration(seconds)*time.Second), now)
				earlierBoundary(until, base.Add(time.Duration(seconds+1)*time.Second), now)
			}
		default:
			if strings.HasPrefix(p.Fact, "ddm.") && facts.DDMFacts != nil {
				for _, item := range facts.DDMFacts.Items {
					if "ddm."+item.StatusItem == p.Fact && item.ObservedAt != nil {
						earlierBoundary(until, *item.ObservedAt, now)
						if p.Op == "age_less_than" || p.Op == "age_greater_than_or_equal" {
							seconds, err := strconv.ParseInt(p.Value, 10, 64)
							if err == nil && seconds <= int64((1<<63-1)/int64(time.Second)) {
								earlierBoundary(until, item.ObservedAt.Add(time.Duration(seconds)*time.Second), now)
							}
						}
					}
				}
			}
		}
	}
	if rule.Not != nil {
		ruleValidityBoundary(*rule.Not, facts, lastSeen, enrolled, liveness, now, until)
	}
	for _, child := range append(append([]Rule{}, rule.All...), rule.Any...) {
		ruleValidityBoundary(child, facts, lastSeen, enrolled, liveness, now, until)
	}
}

type verdictReadOptions struct {
	policyConformance *string
	external          *externalGroupMatches
	serialGroup       uuid.UUID
	generations       map[uuid.UUID]uuid.UUID
	subjects          []uuid.UUID // Nil reads every subject.
	subjectUntil      map[uuid.UUID]time.Time
	validUntil        *time.Time
	maximumAge        time.Duration
	unknownReasons    *PreviewUnknownReasons
	groupRosters      map[string]*groupRoster
	directory         *assignedDirectorySnapshot
}

// Other selectors use their existing source fences. An ordinary group roster
// (including its MDM-only member rows) is not part of their live fact reads.
// Do not turn an unavailable reference into non-membership or admit an OR
// branch in those selectors: only the ordinary group writer opts in.
func (opts verdictReadOptions) ordinaryInputsUnavailable(rule Rule) bool {
	return opts.directory == nil && usesAssignedDirectory(rule) ||
		opts.groupRosters == nil && len(groupReferences(rule)) != 0
}

// PreviewUnknownReasons counts subjects with each kind of undecidable fact.
// A subject can have more than one reason; these counts can overlap.
type PreviewUnknownReasons struct {
	MissingOrInvalid int `json:"missingOrInvalid"`
	Stale            int `json:"stale"`
	Unsupported      int `json:"unsupported"`
}

type unknownReason uint8

const (
	reasonMissing unknownReason = 1 << iota
	reasonStale
	reasonUnsupported
)

func (opts verdictReadOptions) verdict(rule Rule, facts CurrentFacts) Verdict {
	if opts.policyConformance != nil {
		facts.PolicyConformance = *opts.policyConformance
	}
	verdict := canonicalVerdict(rule, facts)
	if counts := opts.unknownReasons; counts != nil && verdict == VerdictUnknown {
		reasons := undecidedReasons(rule, facts)
		if reasons&reasonMissing != 0 {
			counts.MissingOrInvalid++
		}
		if reasons&reasonStale != 0 {
			counts.Stale++
		}
		if reasons&reasonUnsupported != 0 {
			counts.Unsupported++
		}
	}
	return verdict
}

// Only visit unresolved branches. In (A AND B) OR C, A being false is enough
// to decide the first branch; a missing B did not contribute to the outcome.
func undecidedReasons(rule Rule, facts CurrentFacts) unknownReason {
	if matchRule(rule, facts) != matchUnknown {
		return 0
	}
	if rule.Predicate != nil {
		return predicateUnknownReason(*rule.Predicate, facts)
	}
	if rule.Not != nil {
		return undecidedReasons(*rule.Not, facts)
	}
	var result unknownReason
	for _, child := range rule.All {
		result |= undecidedReasons(child, facts)
	}
	for _, child := range rule.Any {
		result |= undecidedReasons(child, facts)
	}
	return result
}

func predicateUnknownReason(predicate Predicate, facts CurrentFacts) unknownReason {
	if facts.Platform == "linux" && unavailableOnLinux(predicate.Fact) {
		return reasonUnsupported
	}
	if strings.HasPrefix(predicate.Fact, CustomAttributeFactPrefix) {
		if facts.AgentlessSubject {
			return reasonUnsupported
		}
		id, _ := customAttributeDefinitionID(predicate.Fact)
		switch facts.CustomAttributes[id].State {
		case "stale":
			return reasonStale
		case "unsupported":
			return reasonUnsupported
		default:
			return reasonMissing
		}
	}
	if key, kind := informationPredicate(predicate.Fact); kind != "" {
		if facts.Platform == "linux" {
			return reasonUnsupported
		}
		if facts.mdmInformationStale[key] {
			return reasonStale
		}
	}
	var reason unknownReason
	switch predicate.Fact {
	case "supervised", "enrolment_type", "ade_enrolled", "installed_app":
		if !facts.AgentlessSubject {
			return reasonUnsupported
		}
	case "filevault_on":
		if !facts.AgentlessSubject || (facts.Platform != "" && facts.Platform != "macos") || (facts.mdm != nil && facts.mdm.enrolmentType == "user-enrollment-device") {
			return reasonUnsupported
		}
	case "storage_free_gb":
		reason = facts.storageFreeReason
	case "storage_capacity_gb":
		reason = facts.storageCapacityReason
	case "posture_verdict", "posture_rule":
		reason = facts.postureReason
	case "open_vulnerability":
		reason = facts.vulnerabilityReason
		if facts.AgentlessSubject {
			return reasonUnsupported
		}
	case "installed_cask", "installed_package":
		if facts.AgentlessSubject {
			return reasonUnsupported
		}
	}
	if reason != 0 {
		return reason
	}
	return reasonMissing
}

func (opts verdictReadOptions) storageReading(value *float64, at *time.Time, now time.Time) (*float64, unknownReason) {
	if value == nil || at == nil || at.After(now) {
		return nil, reasonMissing
	}
	if !opts.current(*at, now, inventory.StorageMaximumAge()) {
		return nil, reasonStale
	}
	return value, 0
}

// current reports whether a reading the server recorded at `at` is within
// limit and within the caller's maximum age, and records when it stops being
// so. The stamp is the server's own clock, so one that commits while this
// evaluation runs is new, not suspect.
func (opts verdictReadOptions) current(at, now time.Time, limit time.Duration) bool {
	if opts.maximumAge > 0 && opts.maximumAge < limit {
		limit = opts.maximumAge
	}
	if now.Sub(at) > limit {
		return false
	}
	if opts.validUntil != nil {
		earlierBoundary(opts.validUntil, at.Add(limit), now)
	}
	return true
}
