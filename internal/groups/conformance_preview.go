package groups

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

const conformanceUnavailable = "unavailable"

type ConformanceChange struct {
	GroupID   string `json:"groupId"`
	GroupName string `json:"groupName"`
	Change    string `json:"change"`
}

type conformanceRule struct {
	id, name string
	rule     Rule
}

// PreviewHomebrewConformance compares membership with a single fact changed.
// Follow saved-rule dependencies in evaluation order, carrying a membership
// change into dependent rules without publishing any group revisions.
func (service *Service) PreviewHomebrewConformance(ctx context.Context, tx pgx.Tx, actor auth.Session, endpoint uuid.UUID, next string, now time.Time) ([]ConformanceChange, error) {
	if !service.valid() || (next != "compliant" && next != "not-evaluated") {
		return nil, ErrInvalid
	}
	if err := requireRead(ctx, tx, actor, now); err != nil {
		return nil, err
	}
	if next == "not-evaluated" {
		next = ""
	}
	rules, order, err := readConformanceRules(ctx, tx)
	if err != nil {
		return nil, err
	}
	changes := []ConformanceChange{}
	changed := map[string]string{}
	visited := map[string]bool{}
	var evaluate func(string) error
	evaluate = func(id string) error {
		group, exists := rules[id]
		if !exists || visited[id] {
			return nil
		}
		visited[id] = true
		affected := ruleUsesFact(group.rule, func(predicate Predicate) bool { return predicate.Fact == "policy_conformance" })
		for _, dependency := range groupReferences(group.rule) {
			if err := evaluate(dependency); err != nil {
				return err
			}
			if _, moves := changed[dependency]; moves {
				affected = true
			}
		}
		if !affected {
			return nil
		}
		change, err := service.conformanceChange(ctx, tx, actor, endpoint, group, next, changed, now)
		if err != nil {
			return err
		}
		if change != "" {
			changed[id] = change
			changes = append(changes, ConformanceChange{GroupID: id, GroupName: group.name, Change: change})
		}
		return nil
	}
	for _, id := range order {
		if err := evaluate(id); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

func readConformanceRules(ctx context.Context, tx pgx.Tx) (map[string]conformanceRule, []string, error) {
	rows, err := tx.Query(ctx, `
		SELECT saved.group_id::text, grp.name, saved.rule
		FROM device_group_rules AS saved JOIN device_groups AS grp ON grp.id=saved.group_id
		ORDER BY grp.name, saved.group_id`)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer rows.Close()
	rules := map[string]conformanceRule{}
	var order []string
	for rows.Next() {
		var group conformanceRule
		var raw []byte
		if err := rows.Scan(&group.id, &group.name, &raw); err != nil || json.Unmarshal(raw, &group.rule) != nil {
			return nil, nil, ErrUnavailable
		}
		rules[group.id] = group
		order = append(order, group.id)
	}
	if rows.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	return rules, order, nil
}

func (service *Service) conformanceChange(ctx context.Context, tx pgx.Tx, actor auth.Session, endpoint uuid.UUID, group conformanceRule, next string, changed map[string]string, now time.Time) (string, error) {
	rule := group.rule
	if err := requireRuleReads(ctx, tx, actor, now, rule, authz.DeviceGroupsRead); err != nil {
		return "", err
	}
	rosters, err := groupRosters(ctx, tx, rule)
	if err != nil {
		return "", err
	}
	directory, err := readAssignedDirectory(ctx, tx, directoryPredicates(rule), []string{endpoint.String()}, nil)
	if err != nil {
		return "", err
	}
	// Match the saved evaluator's treatment of a previously unique serial
	// which is now reported by more than one agent.
	groupID, err := uuid.Parse(group.id)
	if err != nil {
		return "", ErrUnavailable
	}
	options := verdictReadOptions{serialGroup: groupID, subjects: []uuid.UUID{endpoint}, external: &externalGroupMatches{}, groupRosters: rosters, directory: directory}
	// Incomplete external data holds the saved evaluator. That prevents a
	// prediction, not the independent breach review. Read failures still fail it.
	read := func() (Verdict, bool, error) {
		verdicts, complete, err := service.matchingEndpointVerdicts(ctx, tx, rule, now, options)
		if err != nil || (!complete && !ruleUsesExternalGroup(rule)) {
			return VerdictUnknown, false, ErrUnavailable
		}
		return verdicts[endpoint], complete, nil
	}
	before, complete, err := read()
	if err != nil {
		return "", err
	}
	if !complete {
		return conformanceUnavailable, nil
	}
	// A dependent rule must not substitute its current roster for a
	// prediction that the directory could not supply.
	for id, roster := range rosters {
		if move, moves := changed[id]; moves {
			if move == conformanceUnavailable {
				return conformanceUnavailable, nil
			}
			roster.endpoints[endpoint] = move == "join"
		}
	}
	options.policyConformance = &next
	after, complete, err := read()
	if err != nil {
		return "", err
	}
	if !complete {
		return conformanceUnavailable, nil
	}
	if (before == VerdictTrue) == (after == VerdictTrue) {
		return "", nil
	}
	if after == VerdictTrue {
		return "join", nil
	}
	return "leave", nil
}
