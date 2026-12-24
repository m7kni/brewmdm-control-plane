package posture

import (
	"context"
	"errors"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// InventoryCheckInput defines one policy-local check over a collected fact.
type InventoryCheckInput struct {
	Name      string           `json:"name"`
	Predicate groups.Predicate `json:"predicate"`
}

// InventoryCheck is a named predicate with a stable identity for an unchanged
// comparison. Changing the predicate gives it a new exception and grace scope.
type InventoryCheck struct {
	ID string `json:"id"`
	InventoryCheckInput
}

func (service *Service) prepareInventoryCheck(ctx context.Context, tx pgx.Tx, input *InventoryCheckInput, prior *InventoryCheck) (*InventoryCheck, error) {
	if input == nil {
		return nil, nil
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || uint64(utf8.RuneCountInString(name)) > service.limits.CheckPolicyNameMaxChars || // #nosec G115 -- a rune count is never negative.
		strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, ErrInvalidInput
	}
	// Existing checks remain editable if their source definition was retired.
	// A new or changed predicate must fit a currently published fact.
	predicate := input.Predicate
	if prior != nil && predicate == prior.Predicate {
		return &InventoryCheck{ID: prior.ID, InventoryCheckInput: InventoryCheckInput{Name: name, Predicate: predicate}}, nil
	}
	predicate, err := groups.ValidateCompliancePredicate(ctx, tx, predicate)
	if errors.Is(err, groups.ErrInvalid) {
		return nil, ErrInvalidInput
	}
	if err != nil {
		return nil, err
	}
	return &InventoryCheck{ID: "inventory-" + uuid.NewString(), InventoryCheckInput: InventoryCheckInput{Name: name, Predicate: predicate}}, nil
}

type inventoryCheckRule struct {
	platform string
	check    InventoryCheck
}

type inventoryCheckCatalog map[string]inventoryCheckRule

func readInventoryCheckCatalog(ctx context.Context, tx pgx.Tx) (inventoryCheckCatalog, error) {
	rows, err := tx.Query(ctx, `SELECT policy.platform, revision.custom_check
 FROM compliance_check_policies policy JOIN compliance_check_policy_revisions revision
 ON revision.policy_id=policy.id AND revision.revision=policy.current_revision
 WHERE policy.retired_at IS NULL AND revision.custom_check IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	checks := inventoryCheckCatalog{}
	for rows.Next() {
		var item inventoryCheckRule
		if err := rows.Scan(&item.platform, &item.check); err != nil {
			return nil, err
		}
		checks[item.check.ID] = item
	}
	return checks, rows.Err()
}

func (catalog inventoryCheckCatalog) addRules(policy Policy) Policy {
	ids := make([]string, 0, len(catalog))
	for id, item := range catalog {
		if item.platform == policy.Platform {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return policy
	}
	sort.Strings(ids)
	policy.Rules = append([]Rule{}, policy.Rules...)
	for _, id := range ids {
		policy.Rules = append(policy.Rules, catalog[id].rule())
	}
	return policy
}

func (item inventoryCheckRule) rule() Rule {
	return Rule{ID: item.check.ID, Fact: item.check.ID, Name: item.check.Name, Expect: ExpectTrue, Collected: true}
}

func scopedInventoryPolicy(base Policy, refs []CheckPolicyRef, catalog inventoryCheckCatalog) Policy {
	seen := map[string]bool{}
	policy := base
	for _, ref := range refs {
		for _, id := range ref.RuleIDs {
			item, ok := catalog[id]
			if !ok || item.platform != base.Platform || seen[id] {
				continue
			}
			if len(seen) == 0 {
				policy.Rules = append([]Rule{}, base.Rules...)
			}
			seen[id] = true
			policy.Rules = append(policy.Rules, item.rule())
		}
	}
	if len(seen) > 0 {
		sort.Slice(policy.Rules[len(base.Rules):], func(i, j int) bool {
			return policy.Rules[len(base.Rules)+i].ID < policy.Rules[len(base.Rules)+j].ID
		})
	}
	return ScopePolicy(policy, refs)
}

func (catalog inventoryCheckCatalog) subject(refs []CheckPolicyRef, enrolment, endpoint uuid.UUID) groups.ComplianceInventorySubject {
	subject := groups.ComplianceInventorySubject{Enrolment: enrolment, Endpoint: endpoint}
	for _, ref := range refs {
		for _, id := range ref.RuleIDs {
			if item, ok := catalog[id]; ok {
				if subject.Predicates == nil {
					subject.Predicates = map[string]groups.Predicate{}
				}
				subject.Predicates[id] = item.check.Predicate
			}
		}
	}
	return subject
}

func observeInventoryChecks(subject *Subject, readings map[string]groups.ComplianceInventoryResult) {
	for id, reading := range readings {
		subject.Observations = append(subject.Observations, Observation{Fact: id, Source: reading.Source, ObservedAt: reading.ObservedAt, Valid: true, Value: reading.Verdict == groups.VerdictTrue})
	}
}

func inventoryRuleAssigned(ctx context.Context, tx pgx.Tx, policy Policy, enrolment uuid.UUID, id string) (bool, error) {
	if policy.RuleKnown(id) || authoredChecks(policy).RuleKnown(id) {
		return true, nil
	}
	if !strings.HasPrefix(id, "inventory-") {
		return false, nil
	}
	assigned, err := readCheckPolicyAssignments(ctx, tx, []uuid.UUID{enrolment}, map[uuid.UUID]string{enrolment: policy.Platform})
	if err != nil {
		return false, err
	}
	for _, ref := range assigned[enrolment] {
		for _, rule := range ref.RuleIDs {
			if rule == id {
				return true, nil
			}
		}
	}
	return false, nil
}

func inventoryRuleKnown(ctx context.Context, tx pgx.Tx, policy Policy, id string) (bool, error) {
	if policy.RuleKnown(id) || authoredChecks(policy).RuleKnown(id) {
		return true, nil
	}
	if !strings.HasPrefix(id, "inventory-") {
		return false, nil
	}
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM compliance_check_policies policy
 JOIN compliance_check_policy_revisions revision ON revision.policy_id=policy.id AND revision.revision=policy.current_revision
 WHERE policy.platform=$1 AND policy.retired_at IS NULL AND revision.custom_check->>'id'=$2)`, policy.Platform, id).Scan(&exists)
	return exists, err
}
