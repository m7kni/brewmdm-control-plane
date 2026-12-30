package posture

import (
	"context"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
	"github.com/m7kni/brewmdm-control-plane/internal/policyassignmentstate"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Homebrew health facts. Each comes from the agent endpoint the Mac's device
// channel is correlated to (verified, and that agent correlated to no
// other channel); a Mac with no such agent has none of them, so each of its
// Homebrew rules is unknown, never a pass.
const (
	FactAgentReporting                 = "agent-reporting-within-bound"
	FactHomebrewPolicyApplied          = "homebrew-policy-applied"
	FactNoOverdueCriticalVulnerability = "no-overdue-critical-vulnerability"
	FactHomebrewCurrent                = "homebrew-release-supported"
)

// Homebrew health sources.
const (
	// SourceAgentCheckIn is the agent endpoint's last authenticated activity.
	SourceAgentCheckIn = "agent-check-in"
	// SourceAgentPolicyApplication is the agent's application report for the
	// newest delivery of its effective Homebrew policy revision.
	SourceAgentPolicyApplication = "agent-policy-application"
	// SourceAdvisoryFindings is the newest vulnerability advisory refresh.
	SourceAdvisoryFindings = "advisory-findings"
	// SourceHomebrewInventory is the Homebrew version in the agent's current
	// inventory.
	SourceHomebrewInventory = "homebrew-inventory"
)

// HomebrewRuleIDs are the macOS policy's Homebrew health rules, in policy
// order. Reports and exports carry their results.
var HomebrewRuleIDs = []string{"agent-reporting", "homebrew-policy-conformance", "critical-vulnerabilities", "homebrew-current"}

// Policy application outcomes, as the agent acknowledges them.
const (
	policyOutcomeApplied = "applied"
	policyOutcomeRefused = "refused"
	policyOutcomeFailed  = "failed"
)

// AgentFacts is what the server holds about one Mac's correlated agent.
type AgentFacts struct {
	// LastSeenAt is the agent endpoint's last authenticated activity, or
	// zero when no authoritative activity has been recorded.
	LastSeenAt time.Time
	// Policy is the agent's effective Homebrew policy and the newest
	// application report for it.
	Policy policyassignmentstate.Conformance
	// Advisory is the agent's assessment in the newest advisory refresh; nil
	// when that refresh could look up none of its packages, or there is none.
	Advisory *AdvisoryFacts
	// Homebrew is the version in the agent's current inventory; nil when it has
	// reported none.
	Homebrew *HomebrewVersionFacts
}

// HomebrewVersionFacts is the Homebrew version an agent's current inventory
// reports.
type HomebrewVersionFacts struct {
	// Version is the reported Homebrew version, without the command's prefix.
	Version string
	// ReportedAt is when the server last accepted that inventory.
	ReportedAt time.Time
}

// AdvisoryFacts is one agent's assessment in the newest advisory refresh.
type AdvisoryFacts struct {
	// AssessedAt is when the refresh completed.
	AssessedAt time.Time
	// Incomplete is true when any of the agent's packages could not be
	// checked (the provider was unavailable or advisory lookups are switched
	// off), so an absence of findings proves nothing.
	Incomplete bool
	// OverdueCritical counts the open critical findings first detected longer
	// ago than the Owner's grace period, or with no detection on record.
	OverdueCritical int64
}

// HomebrewBounds are the Owner-set bounds the Homebrew rules apply.
type HomebrewBounds struct {
	// Liveness is how long an agent may stay silent: the
	// notifications.endpointStoppedReportingSeconds runtime setting.
	Liveness time.Duration
	// CriticalGrace is how long an open critical finding may stay open: the
	// compliance.criticalVulnerabilityGraceDays runtime setting.
	CriticalGrace time.Duration
	// MinimumHomebrew is the supported Homebrew release the Owner set: the
	// compliance.minimumHomebrewVersion runtime setting, empty when not set.
	MinimumHomebrew string
	// AdvisoryMaxAge is the oldest advisory refresh that still proves
	// anything: the posture limits' catalogue age, which like the advisory
	// refresh is a daily poll. An older refresh makes the rule stale.
	AdvisoryMaxAge time.Duration
}

// HomebrewObservations maps one Mac's agent facts into observations, and
// lists the facts whose reference is missing. Each observation is Current:
// the server derives it at evaluation from a stored record judged against its
// own bound, so the fact-age bound does not make it stale. The exception is an
// advisory refresh older than AdvisoryMaxAge, which is stale. A nil agent
// gives no observation (fact-missing).
//
//   - agent-reporting: the agent's last activity is no older than the
//     liveness bound. Its evidence time is that activity.
//   - homebrew-policy-conformance: the agent applied its effective Homebrew
//     policy revision. Refused or failed is a failure; a delivery not yet
//     acknowledged, or no delivery, is no observation. No effective policy at
//     all leaves nothing to conform to: reference-missing.
//   - critical-vulnerabilities: no open critical finding is overdue. An
//     overdue finding fails the rule even when other packages could not be
//     checked; otherwise an incomplete assessment is unreadable (fact-invalid),
//     never a pass.
//   - homebrew-current: the Homebrew version in the agent's current inventory is
//     no older than the supported release the Owner set. With none set there is
//     nothing to judge against: reference-missing. A version that names no
//     release is unreadable (fact-invalid), and an inventory older than the
//     liveness bound is stale.
func HomebrewObservations(agent *AgentFacts, now time.Time, bounds HomebrewBounds) ([]Observation, []string) {
	missing := []string{}
	if bounds.MinimumHomebrew == "" {
		missing = append(missing, FactHomebrewCurrent)
	}
	if agent == nil {
		return nil, missing
	}
	var observations []Observation
	if !agent.LastSeenAt.IsZero() {
		seen := agent.LastSeenAt.UTC()
		expiry := seen.Add(bounds.Liveness)
		reporting := Observation{Fact: FactAgentReporting, Source: SourceAgentCheckIn, ObservedAt: seen, Valid: true, Value: !now.After(expiry), Current: true}
		if reporting.Value {
			reporting.ExpiresAt = &expiry
		} else {
			reporting.failureSince = expiry
		}
		observations = append(observations, reporting)
	}
	policy := agent.Policy
	switch {
	case policy.BaselineRevision == nil:
		missing = append(missing, FactHomebrewPolicyApplied)
	case policy.ReportedAt == nil:
	case policy.Outcome == policyOutcomeApplied:
		observations = append(observations, Observation{Fact: FactHomebrewPolicyApplied, Source: SourceAgentPolicyApplication, ObservedAt: policy.ReportedAt.UTC(), Valid: true, Value: true, Current: true})
	case policy.Outcome == policyOutcomeRefused || policy.Outcome == policyOutcomeFailed:
		observations = append(observations, Observation{Fact: FactHomebrewPolicyApplied, Source: SourceAgentPolicyApplication, ObservedAt: policy.ReportedAt.UTC(), Valid: true, Current: true})
	default:
		observations = append(observations, Observation{Fact: FactHomebrewPolicyApplied, Source: SourceAgentPolicyApplication, ObservedAt: policy.ReportedAt.UTC(), Current: true})
	}
	if advisory := agent.Advisory; advisory != nil {
		expiry := advisory.AssessedAt.Add(bounds.AdvisoryMaxAge).UTC()
		observation := Observation{Fact: FactNoOverdueCriticalVulnerability, Source: SourceAdvisoryFindings, ObservedAt: advisory.AssessedAt.UTC(), ExpiresAt: &expiry}
		switch {
		case advisory.OverdueCritical > 0:
			observation.Valid = true
			// The refresh time does not say when a finding became overdue.
			observation.failureSince = now
		case !advisory.Incomplete:
			observation.Valid, observation.Value = true, true
		}
		observations = append(observations, observation)
	}
	if homebrew := agent.Homebrew; homebrew != nil && bounds.MinimumHomebrew != "" {
		expiry := homebrew.ReportedAt.Add(bounds.Liveness).UTC()
		observation := Observation{Fact: FactHomebrewCurrent, Source: SourceHomebrewInventory, ObservedAt: homebrew.ReportedAt.UTC(), ExpiresAt: &expiry}
		if release, ok := homebrewRelease(homebrew.Version); ok {
			if order, ordered := patchcompliance.CompareNumericVersions(release, bounds.MinimumHomebrew); ordered {
				observation.Valid, observation.Value = true, order >= 0
			}
		}
		observations = append(observations, observation)
	}
	return observations, missing
}

// homebrewReleasePattern is a Homebrew version as the agent reports it: a
// release, then, for a Homebrew that tracks its development branch, the commits
// since that release and the commit.
var homebrewReleasePattern = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)(?:-[0-9]+-g[0-9a-f]+)?$`)

// homebrewRelease is the release a reported Homebrew version is at or after.
// Any other text (a shallow checkout's ">=4.3.0", for example) names no exact
// release.
func homebrewRelease(version string) (string, bool) {
	match := homebrewReleasePattern.FindStringSubmatch(version)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// observeHomebrew adds a Mac's Homebrew observations to its subject and marks
// the rules whose reference is missing.
func observeHomebrew(policy Policy, agent *AgentFacts, now time.Time, bounds HomebrewBounds, subject *Subject) {
	observations, missing := HomebrewObservations(agent, now, bounds)
	subject.Observations = append(subject.Observations, observations...)
	for _, rule := range policy.Rules {
		for _, fact := range missing {
			if rule.Fact == fact {
				subject.ReferenceMissing = append(subject.ReferenceMissing, rule.ID)
			}
		}
	}
}

// settingsSource reads runtime settings through the caller's transaction.
func settingsSource(tx pgx.Tx) runtimesettings.Source {
	return runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx)
}

// readHomebrewBounds reads the Owner-set Homebrew bounds in the caller's
// snapshot. A settings read that fails fails the whole read: a verdict is
// never judged against a bound the Owner may have changed.
func readHomebrewBounds(ctx context.Context, tx pgx.Tx, advisoryMaxAge time.Duration) (HomebrewBounds, error) {
	source := settingsSource(tx)
	liveness, err := runtimesettings.EndpointStoppedReportingSeconds.Get(ctx, source)
	if err != nil {
		return HomebrewBounds{}, err
	}
	grace, err := runtimesettings.CriticalVulnerabilityGraceDays.Get(ctx, source)
	if err != nil {
		return HomebrewBounds{}, err
	}
	minimum, err := runtimesettings.MinimumHomebrewVersion.Get(ctx, source)
	if err != nil {
		return HomebrewBounds{}, err
	}
	return HomebrewBounds{Liveness: runtimesettings.Seconds(liveness), CriticalGrace: time.Duration(grace) * 24 * time.Hour, AdvisoryMaxAge: advisoryMaxAge, MinimumHomebrew: minimum}, nil
}

// readAgentFacts reads the Homebrew facts of each listed agent endpoint in the
// caller's snapshot, at its database time.
func readAgentFacts(ctx context.Context, tx pgx.Tx, agents []uuid.UUID, now time.Time, grace time.Duration) (map[uuid.UUID]*AgentFacts, error) {
	result := map[uuid.UUID]*AgentFacts{}
	if len(agents) == 0 {
		return result, nil
	}
	// Enrolment gives last_seen_at a default, not a check-in. Keep the
	// endpoint and its other evidence, but do not attest to its liveness.
	rows, err := tx.Query(ctx, `SELECT id, CASE WHEN first_authoritative_activity_at IS NOT NULL THEN last_seen_at END
		FROM managed_endpoints WHERE id = ANY($1::uuid[]) AND status = 'active'`, agents)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id uuid.UUID
		var seen *time.Time
		if err := rows.Scan(&id, &seen); err != nil {
			rows.Close()
			return nil, err
		}
		facts := &AgentFacts{}
		if seen != nil {
			facts.LastSeenAt = seen.UTC()
		}
		result[id] = facts
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	conformance, err := policyassignmentstate.ReadConformance(ctx, tx, agents)
	if err != nil {
		return nil, err
	}
	for id, state := range conformance {
		if agent := result[id]; agent != nil {
			agent.Policy = state
		}
	}
	if err := readHomebrewVersions(ctx, tx, agents, result); err != nil {
		return nil, err
	}
	// The newest refresh is the current assessment, as the vulnerability
	// views read it. A finding's age runs from the detection that opened its
	// current episode. Keep the conservative overdue verdict for a current
	// finding with no open transition. An open transition of unknown age
	// cannot pass while its retained timestamp is inside the grace period.
	assessed, err := tx.Query(ctx, `WITH latest AS (SELECT id, completed_at FROM advisory_refreshes ORDER BY completed_at DESC, id DESC LIMIT 1)
SELECT assessment.device_id, latest.completed_at,
 bool_or(assessment.assessment_state IN ('provider-unavailable', 'disabled', 'unmapped')) OR EXISTS (
   SELECT 1 FROM advisory_findings finding
   JOIN LATERAL (SELECT transition_kind, occurred_at, first_detection_known FROM advisory_finding_transitions transition
    WHERE (transition.device_id, transition.kind, transition.tap_key, transition.token, transition.advisory_id)
        = (finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id)
    ORDER BY transition_sequence DESC LIMIT 1) opened ON true
   WHERE finding.kind IN ('formula','cask') AND finding.refresh_id = latest.id AND finding.device_id = assessment.device_id AND upper(finding.severity) = 'CRITICAL'
   AND NOT advisory_risk_accepted(finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id, $3)
   AND opened.transition_kind = 'detected' AND NOT opened.first_detection_known AND opened.occurred_at >= $2::timestamptz),
 (SELECT count(*) FROM (SELECT DISTINCT finding.kind, finding.tap_key, finding.token, finding.advisory_id
   FROM advisory_findings finding
   LEFT JOIN LATERAL (SELECT transition.transition_kind, transition.occurred_at FROM advisory_finding_transitions transition
    WHERE transition.device_id = finding.device_id AND transition.kind = finding.kind AND transition.tap_key = finding.tap_key
    AND transition.token = finding.token AND transition.advisory_id = finding.advisory_id
    ORDER BY transition.transition_sequence DESC LIMIT 1) opened ON true
   WHERE finding.kind IN ('formula','cask') AND finding.refresh_id = latest.id AND finding.device_id = assessment.device_id AND upper(finding.severity) = 'CRITICAL'
   AND NOT advisory_risk_accepted(finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id, $3)
   AND (opened.transition_kind IS DISTINCT FROM 'detected' OR opened.occurred_at < $2::timestamptz)) overdue)
FROM advisory_package_assessments assessment JOIN latest ON latest.id = assessment.refresh_id
WHERE assessment.kind IN ('formula','cask') AND assessment.device_id = ANY($1::uuid[])
GROUP BY assessment.device_id, latest.id, latest.completed_at
HAVING bool_or(assessment.assessment_state <> 'unmapped')`, agents, now.Add(-grace), now)
	if err != nil {
		return nil, err
	}
	defer assessed.Close()
	for assessed.Next() {
		var id uuid.UUID
		var facts AdvisoryFacts
		if err := assessed.Scan(&id, &facts.AssessedAt, &facts.Incomplete, &facts.OverdueCritical); err != nil {
			return nil, err
		}
		if agent := result[id]; agent != nil {
			facts.AssessedAt = facts.AssessedAt.UTC()
			agent.Advisory = &facts
		}
	}
	return result, assessed.Err()
}

// readHomebrewVersions adds the Homebrew version of each agent's current
// inventory.
func readHomebrewVersions(ctx context.Context, tx pgx.Tx, agents []uuid.UUID, result map[uuid.UUID]*AgentFacts) error {
	rows, err := tx.Query(ctx, `SELECT head.device_id, observation.homebrew_version, observation.last_seen_accepted_at
FROM device_homebrew_inventory_heads head
JOIN homebrew_inventory_observations observation ON observation.device_id = head.device_id AND observation.observation_id = head.observation_id
WHERE head.device_id = ANY($1::uuid[])`, agents)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var facts HomebrewVersionFacts
		if err := rows.Scan(&id, &facts.Version, &facts.ReportedAt); err != nil {
			return err
		}
		if agent := result[id]; agent != nil {
			facts.ReportedAt = facts.ReportedAt.UTC()
			agent.Homebrew = &facts
		}
	}
	return rows.Err()
}

// readInstalledSoftware pairs agent evidence (if any) with overdue MDM app
// findings for each Mac enrolment.
func (service *Service) readInstalledSoftware(ctx context.Context, tx pgx.Tx, rows []deviceRow, now time.Time) (map[uuid.UUID]installedSoftwareFacts, HomebrewBounds, error) {
	var macs, agents []uuid.UUID
	for _, row := range rows {
		if row.platform != MacOSPolicy.Platform {
			continue
		}
		macs = append(macs, row.enrolment)
		if row.agent.Valid {
			agents = append(agents, uuid.UUID(row.agent.Bytes))
		}
	}
	if len(macs) == 0 {
		return nil, HomebrewBounds{}, nil
	}
	bounds, err := readHomebrewBounds(ctx, tx, service.limits.CatalogueMaxAge)
	if err != nil {
		return nil, HomebrewBounds{}, err
	}
	agentFacts, err := readAgentFacts(ctx, tx, agents, now, bounds.CriticalGrace)
	if err != nil {
		return nil, HomebrewBounds{}, err
	}
	appFacts, err := readOverdueMDMAppEvidence(ctx, tx, macs, now.Add(-bounds.CriticalGrace), now)
	if err != nil {
		return nil, HomebrewBounds{}, err
	}
	facts := make(map[uuid.UUID]installedSoftwareFacts, len(macs))
	for _, row := range rows {
		if row.platform == MacOSPolicy.Platform {
			facts[row.enrolment] = installedSoftwareFacts{agent: agentFacts[uuid.UUID(row.agent.Bytes)], overdueMDMAsOf: appFacts[row.enrolment]}
		}
	}
	return facts, bounds, nil
}

// HomebrewResult is one Mac's Homebrew health rule results.
type HomebrewResult struct {
	EnrolmentID string
	// AgentID is the agent endpoint the rules read, nil when the Mac has none.
	AgentID       *string
	PolicyVersion int
	// Rules are the Homebrew rules the Mac is held to, in policy order.
	Rules []RuleResult
}

// HomebrewResults evaluates the Homebrew health rules, and only those, of
// every enrolled Mac in the caller's snapshot at its database time. Scoping,
// Owner switches, exceptions and the evaluation itself are the verdict's own,
// so each result is the one the posture reads show; the Mac's other facts are
// not read. It reads a limits-file page of devices at a time and checks no
// session: a report or export authorises itself first.
func HomebrewResults(ctx context.Context, tx pgx.Tx, limits adminapi.PostureLimits) ([]HomebrewResult, error) {
	return homebrewResults(ctx, tx, limits, nil)
}

// HomebrewResultsForScope evaluates the Homebrew health rules only for Macs
// visible under the caller's qualifying assignments.
func HomebrewResultsForScope(ctx context.Context, tx pgx.Tx, limits adminapi.PostureLimits, userID uuid.UUID, qualified []uuid.UUID) ([]HomebrewResult, error) {
	if userID == uuid.Nil || len(qualified) == 0 {
		return []HomebrewResult{}, nil
	}
	return homebrewResults(ctx, tx, limits, &accessScope{userID: userID, qualified: qualified})
}

func homebrewResults(ctx context.Context, tx pgx.Tx, limits adminapi.PostureLimits, scope *accessScope) ([]HomebrewResult, error) {
	if limits.FleetDevices == 0 || limits.FleetDevices >= math.MaxInt32 || limits.FactMaxAge <= 0 || limits.OfflineNonCompliant <= 0 || limits.CatalogueMaxAge <= 0 {
		return nil, ErrUnavailable
	}
	service := &Service{limits: limits}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return nil, err
	}
	switches, err := readSwitches(ctx, tx)
	if err != nil {
		return nil, err
	}
	periods, err := readLimits(ctx, tx)
	if err != nil {
		return nil, err
	}
	page := int64(limits.FleetDevices) // #nosec G115 -- bounded below MaxInt32 above.
	result, after := []HomebrewResult{}, uuid.Nil
	for {
		var query pgx.Rows
		if scope == nil {
			query, err = tx.Query(ctx, deviceColumns+` AND enrolment.id > $2 ORDER BY enrolment.id LIMIT $3`, []string{MacOSPolicy.Platform}, after, page)
		} else {
			query, err = tx.Query(ctx, accessScopeCTE("$4", "$5")+deviceColumns+` AND `+devicescope.EnrolmentChannelPredicate("enrolment.id", "enrolment.device_channel_id")+` AND enrolment.id > $2 ORDER BY enrolment.id LIMIT $3`,
				[]string{MacOSPolicy.Platform}, after, page, scope.userID, scope.qualified)
		}
		if err != nil {
			return nil, err
		}
		rows, err := scanDevices(query)
		if err != nil || len(rows) == 0 {
			return result, err
		}
		evaluated, err := service.homebrewPage(ctx, tx, now, rows, switches, periods)
		if err != nil {
			return nil, err
		}
		result = append(result, evaluated...)
		if int64(len(rows)) < page {
			return result, nil
		}
		after = rows[len(rows)-1].enrolment
	}
}

func (service *Service) homebrewPage(ctx context.Context, tx pgx.Tx, now time.Time, rows []deviceRow, switches switchSet, limits Limits) ([]HomebrewResult, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	platformOf := map[uuid.UUID]string{}
	for _, row := range rows {
		ids = append(ids, row.enrolment)
		platformOf[row.enrolment] = row.platform
	}
	exceptions, err := readLiveExceptions(ctx, tx, rows, now)
	if err != nil {
		return nil, err
	}
	assigned, err := readCheckPolicyAssignments(ctx, tx, ids, platformOf)
	if err != nil {
		return nil, err
	}
	facts, bounds, err := service.readInstalledSoftware(ctx, tx, rows, now)
	if err != nil {
		return nil, err
	}
	result := make([]HomebrewResult, 0, len(rows))
	for _, row := range rows {
		policy := ScopePolicy(switches.apply(MacOSPolicy), assigned[row.enrolment])
		policy.Rules = slices.DeleteFunc(slices.Clone(policy.Rules), func(rule Rule) bool { return !slices.Contains(HomebrewRuleIDs, rule.ID) })
		lastSeen := row.lastSeen
		subject := Subject{LastSeenAt: &lastSeen, Exceptions: exceptions[row.enrolment]}
		facts[row.enrolment].observe(policy, now, bounds, &subject)
		item := HomebrewResult{EnrolmentID: row.enrolment.String(), PolicyVersion: policy.Version, Rules: Evaluate(policy, subject, now, limits).Rules}
		if row.agent.Valid {
			id := uuid.UUID(row.agent.Bytes).String()
			item.AgentID = &id
		}
		result = append(result, item)
	}
	return result, nil
}
