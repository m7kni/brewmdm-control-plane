package groups

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func removalFactAge() (time.Duration, error) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return 0, ErrUnavailable
	}
	return time.Duration(limits.FactsMaxAgeSeconds) * time.Second, nil // #nosec G115 -- CohortLimitsV1 bounds seconds to a duration.
}

// Keep roster semantics. A removal verdict additionally needs fresh facts
// with the same result. Each enrolment carries its own earliest deadline.
func publishRemovalVerdicts(ctx context.Context, tx pgx.Tx, group uuid.UUID, revision int64, rule Rule, triggerKind string, now time.Time, roster map[uuid.UUID]Verdict, opts verdictReadOptions) error {
	ids := []uuid.UUID{}
	gens := []uuid.UUID{}
	values := []string{}
	untils := []time.Time{}
	if len(roster) > 0 {
		age, err := removalFactAge()
		if err != nil {
			return err
		}
		until := now.Add(age)
		generations := opts.generations
		opts.generations, opts.maximumAge, opts.validUntil = make(map[uuid.UUID]uuid.UUID), age, &until
		opts.subjectUntil = make(map[uuid.UUID]time.Time)
		opts.subjects = make([]uuid.UUID, 0, len(roster))
		for id, verdict := range roster {
			if verdict != VerdictUnknown {
				opts.subjects = append(opts.subjects, id)
			}
		}
		strict, ready, err := (*Service)(nil).matchingAgentlessVerdicts(ctx, tx, rule, now, opts)
		if err != nil {
			return err
		}
		if ready {
			for id, v := range roster {
				gen := generations[id]
				if gen == uuid.Nil || opts.generations[id] != gen || v == VerdictUnknown || strict[id] != v || !opts.subjectUntil[id].After(now) {
					continue
				}
				ids = append(ids, id)
				gens = append(gens, gen)
				values = append(values, string(v))
				untils = append(untils, opts.subjectUntil[id])
			}
		}
	}
	// Include former subjects too. A lost correlation, missing generation or
	// incomplete evaluation must break continuity even on an unchanged roster.
	// An enrolment waiting at Setup Assistant is included whatever represents it:
	// with an active agent endpoint its row stays unknown, and only records that
	// this pass ran (mdm.ReadHeldGroupEvaluation).
	// The evaluator holds the group and rule rows FOR UPDATE throughout
	// publication. MERGE runs the rule and continuity trigger once per write.
	// Agentless enrolments cannot report Homebrew packages. On a complete
	// scheduled pass their unchanged unknown verdict carries no authority.
	// Still record each on-demand evaluation and each Setup Assistant pass.
	unsupported := triggerKind == "schedule" && roster != nil && rule.Predicate != nil && rule.Predicate.Fact == "installed_package"
	_, err := tx.Exec(ctx, `WITH subjects AS MATERIALIZED (
 SELECT enrolment.id,d.authentication_generation,(`+devicesubject.AgentlessEligibility+`) AS eligible,
 enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL AND EXISTS(
  SELECT 1 FROM mdm_setup_assistant_states setup WHERE setup.enrolment_id=enrolment.id AND setup.awaiting_configuration) AS held
 FROM mdm_enrolments enrolment JOIN mdm_devices d USING(device_channel_id)
 ), results AS (
 SELECT s.id,s.held,coalesce(s.authentication_generation,old.authentication_generation) AS generation,
 CASE WHEN s.eligible AND s.authentication_generation=x.generation THEN x.verdict ELSE 'unknown' END AS verdict,
 CASE WHEN s.eligible AND s.authentication_generation=x.generation THEN x.valid_until ELSE $3::timestamptz END AS valid_until
 FROM subjects s LEFT JOIN device_group_enrolment_verdicts old ON old.group_id=$1 AND old.enrolment_id=s.id
 LEFT JOIN unnest($4::uuid[],$5::uuid[],$6::text[],$7::timestamptz[]) x(id,generation,verdict,valid_until) ON x.id=s.id
 WHERE old.group_id IS NOT NULL OR ((s.eligible OR s.held) AND s.authentication_generation IS NOT NULL)
 ) MERGE INTO device_group_enrolment_verdicts AS target
 USING (
 SELECT r.group_id,x.id,x.held,x.generation,sha256(convert_to(r.rule::text,'UTF8')) AS digest,x.verdict,x.valid_until
 FROM results x JOIN device_group_rules r ON r.group_id=$1
 ) AS source ON target.group_id=source.group_id AND target.enrolment_id=source.id
 WHEN MATCHED AND $8::boolean AND NOT source.held AND source.verdict='unknown' AND target.verdict='unknown'
 AND target.authentication_generation=source.generation AND target.group_revision=$2
 AND target.rule_digest=source.digest AND target.evaluated_at<=$3::timestamptz THEN DO NOTHING
 WHEN MATCHED THEN UPDATE SET authentication_generation=source.generation,
 group_revision=$2,rule_digest=source.digest,verdict=source.verdict,
 evaluated_at=$3::timestamptz,valid_until=source.valid_until
 WHEN NOT MATCHED THEN INSERT (group_id,enrolment_id,authentication_generation,group_revision,rule_digest,verdict,evaluated_at,valid_until)
 VALUES (source.group_id,source.id,source.generation,$2,source.digest,source.verdict,$3::timestamptz,source.valid_until)`, group, revision, now, ids, gens, values, untils, unsupported)
	if err != nil {
		return verdictReadFailure{cause: err}
	}
	return nil
}

// DynamicAppRemovalCurrent reads the ordinary rule evaluator in Connect's
// transaction, including any facts projected by that very request. A dynamic
// referenced roster is not live evidence: it cannot prove a nested negative.
// The caller already holds the target and group delivery fences.
func DynamicAppRemovalCurrent(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, groups []uuid.UUID, publication *customattribute.PublicationRead) (bool, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	age, err := removalFactAge()
	if err != nil {
		return false, err
	}
	until := now.Add(age)
	for _, group := range groups {
		var rule Rule
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT rule FROM device_group_rules WHERE group_id=$1`, group).Scan(&raw); err != nil {
			return false, err
		}
		if json.Unmarshal(raw, &rule) != nil {
			return false, nil
		}
		rule, err = CanonicalizeRule(rule)
		if err != nil {
			return false, nil
		}
		if len(ruleInventoryNeeds(rule).customAttributes) != 0 {
			if err := publication.Observe(ctx, tx); err != nil {
				return false, err
			}
		}
		var rosters map[string]*groupRoster
		if refs := groupReferences(rule); len(refs) != 0 {
			var nestedDynamic bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id::text=ANY($1::text[]))`, refs).Scan(&nestedDynamic); err != nil || nestedDynamic {
				return false, err
			}
			rosters, err = groupRosters(ctx, tx, rule)
			if err != nil {
				return false, err
			}
		}
		directory, err := readAssignedDirectory(ctx, tx, directoryPredicates(rule), []string{}, []string{enrolment.String()})
		if err != nil {
			return false, err
		}
		deadlines := make(map[uuid.UUID]time.Time, 1)
		opts := verdictReadOptions{subjects: []uuid.UUID{enrolment}, maximumAge: age, validUntil: &until, subjectUntil: deadlines, groupRosters: rosters, directory: directory}
		verdicts, ready, err := (*Service)(nil).matchingAgentlessVerdicts(ctx, tx, rule, now, opts)
		if err != nil || !ready || verdicts[enrolment] != VerdictFalse {
			return false, err
		}
		earlierBoundary(&until, deadlines[enrolment], now)
	}
	checked, err := store.DatabaseNow(ctx, tx)
	return err == nil && checked.Before(until), err
}
