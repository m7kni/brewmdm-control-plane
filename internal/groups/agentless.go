package groups

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// Agentless members are MDM device-channel enrolments that no active agent
// endpoint stands for: an iPhone, or a Mac that was never correlated. Their
// identity is the enrolment id. A Mac with a verified correlation to an
// active endpoint is represented by that endpoint alone, so a mixed group never
// counts one device twice. A suggestion or conflict leaves the enrolment independent.
//
// MDM reports and admin-set attributes can describe an agentless subject.
// Agent-derived facts stay unknown, even under negation.

const agentlessEligibleSQL = `SELECT enrolment.id,d.authentication_generation FROM mdm_enrolments AS enrolment JOIN mdm_devices d USING(device_channel_id) WHERE ` + devicesubject.AgentlessEligibility + ` AND ($1::uuid[] IS NULL OR enrolment.id=ANY($1::uuid[])) ORDER BY enrolment.id`

func requireNewAgentlessMembers(ctx context.Context, tx pgx.Tx, requested, current []uuid.UUID) error {
	// History can contain an enrolment that later retired or gained an agent.
	// Keeping or removing it must not block changes to the rest of the roster.
	existing := make(map[uuid.UUID]bool, len(current))
	for _, id := range current {
		existing[id] = true
	}
	var added []uuid.UUID
	for _, id := range requested {
		if !existing[id] {
			added = append(added, id)
		}
	}
	if len(added) == 0 {
		return nil
	}
	// The revision insert takes the enrolment foreign-key lock. Don't take a
	// stronger lock here: MDM profile composition locks the enrolment before
	// it reads the group, while a revision writer already holds the group.
	rows, err := tx.Query(ctx, `SELECT enrolment.id FROM mdm_enrolments AS enrolment
		WHERE enrolment.id=ANY($1::uuid[]) AND `+devicesubject.AgentlessEligibility, added)
	if err != nil {
		return ErrUnavailable
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return ErrUnavailable
	}
	if len(ids) != len(added) {
		return ErrConflict
	}
	return nil
}

// matchingAgentlessVerdicts returns the rule's verdict for each eligible
// agentless enrolment, keyed by enrolment id. It reads typed facts only through
// statusfacts.VisitEnrolmentsWithAvailability, which honours the enrolment's
// current authentication generation and retained report provenance.
func (service *Service) matchingAgentlessVerdicts(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, options ...verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
	return verdictsInStages(rule, options, func(rule Rule, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
		return service.readAgentlessVerdicts(ctx, tx, rule, now, opts)
	})
}

func (service *Service) readAgentlessVerdicts(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, opts verdictReadOptions) (map[uuid.UUID]Verdict, bool, error) {
	if opts.ordinaryInputsUnavailable(rule) {
		return nil, false, nil
	}
	var externalSnapshot *uuid.UUID
	if ruleUsesExternalGroup(rule) {
		var deadlines []*time.Time
		if opts.validUntil != nil {
			deadlines = append(deadlines, opts.validUntil)
		}
		snapshot, err := externalGroupSnapshot(ctx, tx, now, deadlines...)
		if err != nil {
			return nil, false, err
		}
		if snapshot == nil {
			return nil, false, nil
		}
		externalSnapshot = snapshot
	}
	rows, err := tx.Query(ctx, agentlessEligibleSQL, opts.subjects)
	if err != nil {
		return nil, false, verdictReadFailure{cause: err}
	}
	enrolments := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		var generation *uuid.UUID
		if err := rows.Scan(&id, &generation); err != nil {
			rows.Close()
			return nil, false, verdictReadFailure{cause: err}
		}
		if opts.generations != nil && generation != nil {
			opts.generations[id] = *generation
		}
		enrolments = append(enrolments, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, verdictReadFailure{cause: err}
	}
	readsTypedFacts := ruleUsesTypedFacts(rule)
	needs := ruleInventoryNeeds(rule)
	var attributes customAttributeSnapshot
	if len(needs.customAttributes) > 0 && len(enrolments) > 0 {
		if attributes, err = readCustomAttributes(ctx, tx, needs.customAttributes, "enrolment"); err != nil {
			return nil, false, err
		}
	}
	mdmOpts := opts
	if opts.subjectUntil != nil {
		mdmOpts.validUntil = nil // The batched reader returns these deadlines per subject.
	}
	mdmFacts, err := readMDMGroupFacts(ctx, tx, rule, enrolments, mdmOpts, now)
	if err != nil {
		return nil, false, err
	}
	var externalGroups map[uuid.UUID]externalMembership
	if externalSnapshot != nil {
		matches, err := readExternalGroups(ctx, tx, *externalSnapshot, mdmOpts, now)
		if err != nil {
			return nil, false, err
		}
		externalGroups = matches.enrolments
	}
	var information map[uuid.UUID]*mdmInformation
	var extraInformation map[uuid.UUID]map[string]informationReading
	if needs.extraMDMInformation && len(enrolments) > 0 {
		if extraInformation, err = readMDMInformationPredicates(ctx, tx, enrolments, false); err != nil {
			return nil, false, err
		}
	}
	var posture map[uuid.UUID]postureReading
	var withoutAgent map[uuid.UUID]bool
	var limits adminapi.PostureLimits
	if needs.mdmInformation && len(enrolments) > 0 {
		// A serial comes from the enrolment and needs no DeviceInformation history.
		observations := needs.storage || ruleUsesFact(rule, func(p Predicate) bool { return p.Fact == "device_name" })
		if information, err = readAgentlessInformation(ctx, tx, enrolments, observations, ruleUsesSerial(rule)); err != nil {
			return nil, false, err
		}
	}
	if needs.posture && len(enrolments) > 0 {
		if limits, err = postureLimits(); err != nil {
			return nil, false, ErrUnavailable
		}
		if posture, err = readEnrolmentPosture(ctx, tx, enrolments); err != nil {
			return nil, false, err
		}
	}
	if needs.agentPresence && len(enrolments) > 0 {
		if withoutAgent, err = readEnrolmentsWithoutAgent(ctx, tx, enrolments); err != nil {
			return nil, false, err
		}
	}
	migrationWaves, err := readMigrationWaves(ctx, tx, rule)
	if err != nil {
		return nil, false, err
	}
	absent := false
	verdicts := make(map[uuid.UUID]Verdict, len(enrolments))
	decide := func(id uuid.UUID, document *statusfacts.DeviceFacts) {
		opts := opts
		var subjectUntil time.Time
		if opts.subjectUntil != nil {
			if opts.validUntil != nil {
				subjectUntil = *opts.validUntil
			}
			opts.validUntil = &subjectUntil
			if mdm := mdmFacts[id]; mdm != nil {
				earlierBoundary(opts.validUntil, mdm.validUntil, now)
			}
		}
		facts := CurrentFacts{AgentlessSubject: true, Packages: map[string][]string{}, ExternalGroupIDs: map[string]bool{}, DDMEvaluatedAt: now,
			subjectID: id, groupRosters: opts.groupRosters, directory: opts.directory, migrationWaves: migrationWaves}
		if membership, known := externalGroups[id]; known {
			facts.ExternalGroupMembershipKnown = true
			if opts.validUntil != nil {
				earlierBoundary(opts.validUntil, membership.validUntil, now)
			}
			for _, groupID := range membership.ids {
				facts.ExternalGroupIDs[groupID] = true
			}
		}
		if len(needs.customAttributes) > 0 {
			facts.CustomAttributes = attributes.readings(id, nil, nil)
		}
		var lastSeen time.Time
		if mdm := mdmFacts[id]; mdm != nil {
			facts.mdm = mdm
			lastSeen = mdm.lastSeen
			facts.Platform, facts.OSVersion, facts.HardwareModel = mdm.platform, mdm.version, mdm.model
			// MDM does not fill the agent's architecture fact.
			facts.DeviceFactsKnown = mdm.version != "" || mdm.model != ""
			if !mdm.lastSeen.IsZero() {
				facts.LastSeenAgeSeconds = int64(now.Sub(mdm.lastSeen) / time.Second)
			}
		}
		if withoutAgent[id] {
			facts.AgentPresent = &absent
		}
		facts.loadPosture(posture, id, opts, now, limits.FactMaxAge)
		facts.loadMDMInformation(extraInformation[id], opts, now)
		if mdm := information[id]; mdm != nil {
			usable := func(at time.Time) bool {
				return opts.maximumAge <= 0 || (!at.After(now) && now.Sub(at) <= opts.maximumAge)
			}
			boundary := func(at time.Time) {
				if opts.maximumAge > 0 && opts.validUntil != nil {
					earlierBoundary(opts.validUntil, at.Add(opts.maximumAge), now)
				}
			}
			// The serial number is the enrolment record's, not an observation.
			facts.SerialNumber = mdm.serial
			if mdm.name != "" && usable(mdm.nameAt) {
				facts.DeviceName = mdm.name
				boundary(mdm.nameAt)
			}
			if needs.storage {
				switch {
				case mdm.storageSupported:
					facts.StorageFreeGB, facts.storageFreeReason = opts.storageReading(mdm.free, &mdm.freeAt, now)
					facts.StorageCapacityGB, facts.storageCapacityReason = opts.storageReading(mdm.capacity, &mdm.capacityAt, now)
				case mdm.storageSupportKnown:
					facts.storageFreeReason, facts.storageCapacityReason = reasonUnsupported, reasonUnsupported
				}
			}
		}
		facts.DDMFacts, facts.ddmValidated = document, document != nil
		if opts.maximumAge > 0 {
			restrictDDMToAge(&facts, func(at *time.Time) bool { return at != nil && !at.After(now) && now.Sub(*at) <= opts.maximumAge })
			if opts.validUntil != nil {
				ddmAgeBoundaries(facts, opts, now)
			}
		}
		if opts.validUntil != nil {
			ruleValidityBoundary(rule, facts, lastSeen, time.Time{}, time.Time{}, now, opts.validUntil)
		}
		verdicts[id] = opts.verdict(rule, facts)
		if opts.subjectUntil != nil {
			opts.subjectUntil[id] = subjectUntil
		}
	}
	if readsTypedFacts && len(enrolments) > 0 {
		// Visit bounded batches. The whole fleet can take hundreds of megabytes.
		if err := statusfacts.VisitEnrolmentsWithAvailability(ctx, tx, enrolments, func(id uuid.UUID, document statusfacts.DeviceFacts, available bool) error {
			if available {
				decide(id, &document)
			}
			return nil
		}); err != nil {
			return nil, false, verdictReadFailure{cause: err}
		}
	}
	for _, id := range enrolments {
		if _, decided := verdicts[id]; !decided {
			decide(id, nil)
		}
	}
	return verdicts, true, nil
}

func matchingAgentlessIDs(verdicts map[uuid.UUID]Verdict) []uuid.UUID {
	ids := []uuid.UUID{}
	for id, verdict := range verdicts {
		if verdict == VerdictTrue {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return ids
}

// PreviewAgentlessVerdictsTx evaluates a dynamic rule over agentless MDM
// enrolments in the caller's database snapshot. Keys are enrolment ids. Like
// PreviewVerdictsTx it writes nothing.
func PreviewAgentlessVerdictsTx(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time) (map[uuid.UUID]Verdict, bool, error) {
	if tx == nil || now.IsZero() {
		return nil, false, ErrUnavailable
	}
	canonical, err := CanonicalizeRule(rule)
	if err != nil {
		return nil, false, err
	}
	return (*Service)(nil).matchingAgentlessVerdicts(ctx, tx, canonical, now)
}

// PreviewAgentlessVerdictsUntilTx also returns the earliest time-only validity
// boundary, as PreviewVerdictsUntilTx does for endpoints.
func PreviewAgentlessVerdictsUntilTx(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time, maximumAge ...time.Duration) (map[uuid.UUID]Verdict, bool, time.Time, error) {
	canonical, err := CanonicalizeRule(rule)
	if err != nil || tx == nil {
		return nil, false, time.Time{}, ErrUnavailable
	}
	var until time.Time
	opts := verdictReadOptions{validUntil: &until}
	if len(maximumAge) > 0 {
		opts.maximumAge = maximumAge[0]
	}
	verdicts, ready, err := (*Service)(nil).matchingAgentlessVerdicts(ctx, tx, canonical, now, opts)
	return verdicts, ready, until, err
}

// readEnrolmentsWithoutAgent returns the agentless enrolments known to have no
// agent: the platform has no agent, or the endpoint that stood for the device
// is no longer active. A Mac that was never correlated may have one.
func readEnrolmentsWithoutAgent(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := tx.Query(ctx, `SELECT enrolment.id FROM mdm_enrolments AS enrolment
		JOIN mdm_devices AS device ON device.device_channel_id=enrolment.device_channel_id
		WHERE enrolment.id=ANY($1::uuid[]) AND (device.platform<>'macos' OR EXISTS (
			SELECT 1 FROM mdm_agent_device_correlations AS correlation
			JOIN managed_endpoints AS endpoint ON endpoint.id=correlation.agent_device_id AND endpoint.status<>'active'
			WHERE correlation.device_channel_id=enrolment.device_channel_id AND correlation.status='verified'))`, enrolments)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	result := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		result[id] = true
	}
	return result, nil
}

// restrictDDMToAge treats typed items that fail the freshness test as
// unreported, on a detached copy of the document.
func restrictDDMToAge(facts *CurrentFacts, usable func(*time.Time) bool) {
	if facts.DDMFacts == nil {
		return
	}
	detached := *facts.DDMFacts
	detached.Items = append([]statusfacts.Item(nil), facts.DDMFacts.Items...)
	for i, item := range detached.Items {
		if !usable(item.ObservedAt) {
			// The closed document requires an unreported item's value to be the
			// JSON null literal; an empty value fails validation and would turn
			// every typed predicate unknown, not just the stale item's.
			detached.Items[i] = statusfacts.Item{StatusItem: item.StatusItem, Kind: item.Kind, State: "unreported", Value: json.RawMessage(`null`)}
		}
	}
	facts.DDMFacts = &detached
}

// ddmAgeBoundaries records when each retained typed item stops being fresh.
func ddmAgeBoundaries(facts CurrentFacts, opts verdictReadOptions, now time.Time) {
	if facts.DDMFacts == nil || opts.validUntil == nil {
		return
	}
	for _, item := range facts.DDMFacts.Items {
		if item.ObservedAt != nil {
			earlierBoundary(opts.validUntil, item.ObservedAt.Add(opts.maximumAge), now)
		}
	}
}

func ruleUsesTypedFacts(rule Rule) bool {
	if rule.Predicate != nil {
		return strings.HasPrefix(rule.Predicate.Fact, "ddm.")
	}
	if rule.Not != nil {
		return ruleUsesTypedFacts(*rule.Not)
	}
	for _, child := range rule.All {
		if ruleUsesTypedFacts(child) {
			return true
		}
	}
	for _, child := range rule.Any {
		if ruleUsesTypedFacts(child) {
			return true
		}
	}
	return false
}
