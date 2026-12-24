package groups

import (
	"context"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

const deviceGroupFact = secrettarget.DeviceGroupFact

// ErrRuleCycle refuses an edge that would close a group dependency cycle.
var ErrRuleCycle = fmt.Errorf("%w: group rule dependency cycle", ErrConflict)

// groupReferences collects every edge, even if a boolean branch currently
// cannot match. Otherwise a later fact change could reintroduce a cycle.
func groupReferences(rule Rule) []string {
	var ids []string
	ruleUsesFact(rule, func(p Predicate) bool {
		if p.Fact == deviceGroupFact && !slices.Contains(ids, p.Value) {
			ids = append(ids, p.Value)
		}
		return false
	})
	return ids
}

// validateGroupReferences runs only in the read-committed group rule writer,
// under the same writer lease as roster publication, after locking the dependent.
func validateGroupReferences(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	var cyclic, missing bool
	if err := tx.QueryRow(ctx, `WITH RECURSIVE edges AS (`+secrettarget.GroupReferenceEdgesSQL+`), reachable(id) AS (
		SELECT unnest($1::text[])
		UNION
		SELECT edge.source_id FROM edges AS edge JOIN reachable ON reachable.id=edge.dependent_id
	)
	SELECT EXISTS(SELECT 1 FROM reachable WHERE id=$2),
		EXISTS(SELECT 1 FROM unnest($1::text[]) AS requested(id) WHERE NOT EXISTS (
			SELECT 1 FROM device_groups AS g WHERE g.id=requested.id::uuid AND g.current_revision>0))`, refs, groupID.String()).Scan(&cyclic, &missing); err != nil {
		return ErrUnavailable
	}
	if cyclic {
		return ErrRuleCycle
	}
	if missing {
		return ErrNotFound
	}
	return nil
}

// groupRosters reads both subject kinds from the same published revisions.
// A nil map entry means the reference no longer has a published roster; an
// existing empty roster proves non-membership. Never inspect old revisions or
// recalculate another group's rule as a side effect of evaluating this one.
func groupRosters(ctx context.Context, tx pgx.Tx, rule Rule) (map[string]*groupRoster, error) {
	ids := groupReferences(rule)
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT g.id::text, r.protected_target_eligible,
		ARRAY(SELECT member.endpoint_id FROM device_group_memberships AS member WHERE member.group_id=r.group_id AND member.revision=r.revision),
		ARRAY(SELECT member.enrolment_id FROM device_group_enrolment_memberships AS member WHERE member.group_id=r.group_id AND member.revision=r.revision)
		FROM device_groups AS g JOIN device_group_revisions AS r ON r.group_id=g.id AND r.revision=g.current_revision
		WHERE g.id=ANY(ARRAY(SELECT id::uuid FROM unnest($1::text[]) AS requested(id)))`, ids)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	type rosterRow struct {
		ID                    string
		Eligible              bool
		Endpoints, Enrolments []uuid.UUID
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rosterRow])
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	result := make(map[string]*groupRoster, len(found))
	for _, row := range found {
		r := &groupRoster{eligible: row.Eligible, endpoints: make(map[uuid.UUID]bool, len(row.Endpoints)), enrolments: make(map[uuid.UUID]bool, len(row.Enrolments))}
		for _, id := range row.Endpoints {
			r.endpoints[id] = true
		}
		for _, id := range row.Enrolments {
			r.enrolments[id] = true
		}
		result[row.ID] = r
	}
	return result, nil
}

type groupRoster struct {
	eligible              bool
	endpoints, enrolments map[uuid.UUID]bool
}

// A dependency is part of a published roster's origin, even when another
// Boolean branch decides every current device's membership. Missing rosters
// do not prove eligibility either. Do not follow the saved graph in place of
// the exact published rosters actually used by this evaluation.
func eligibleGroupDependencies(rule Rule, rosters map[string]*groupRoster) bool {
	for _, id := range groupReferences(rule) {
		if roster := rosters[id]; roster == nil || !roster.eligible {
			return false
		}
	}
	return true
}

func matchGroupReference(p Predicate, facts CurrentFacts) matchResult {
	roster := facts.groupRosters[p.Value]
	if roster == nil {
		return matchUnknown
	}
	present := roster.endpoints[facts.subjectID]
	if facts.AgentlessSubject {
		present = roster.enrolments[facts.subjectID]
	}
	if present == (p.Op == "present") {
		return matchTrue
	}
	return matchFalse
}
