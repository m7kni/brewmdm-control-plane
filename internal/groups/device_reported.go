package groups

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// FactDeviceReported reports whether a rule fact is populated from a device or
// agent report rather than server, directory or operator-maintained records.
// Unknown facts fail safe as device-reported so administrators are warned
// whenever a device report can influence access group membership.
func FactDeviceReported(fact string, adminCustomAttributes map[string]bool) bool {
	if id, ok := customAttributeDefinitionID(fact); ok {
		return !adminCustomAttributes[id]
	}
	switch fact {
	case "platform", "ring", "liveness", "last_seen_age", "enrolment_age",
		"custodian", "asset_tag", "department", "location", "notes",
		tagsFact, "operator.purchase_date", "operator.supplier", "operator.order_number",
		"operator.warranty_end", "operator.lease_end", "operator.price",
		"external_group", deviceGroupFact,
		directoryGroupFact, directoryDepartmentFact, directoryTitleFact,
		"enrolment_type", "ade_enrolled", "agent_present":
		return false
	default:
		return true
	}
}

// RuleUsesDeviceReportedFacts reports whether any predicate in rule (including
// alternative branches and negations) reads a device-reported fact.
func RuleUsesDeviceReportedFacts(rule Rule, adminCustomAttributes map[string]bool) bool {
	return ruleUsesFact(rule, func(p Predicate) bool {
		return FactDeviceReported(p.Fact, adminCustomAttributes)
	})
}

// GroupUsesDeviceReportedFactsTx reports whether groupID or any group its rule
// transitively references depends on device-reported facts.
func GroupUsesDeviceReportedFactsTx(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) (bool, error) {
	items := []Group{{ID: groupID.String()}}
	if err := attachDeviceReportedMembership(ctx, tx, items); err != nil {
		return false, err
	}
	return items[0].DeviceReportedMembership, nil
}

// attachDeviceReportedMembership inspects group summary metadata (not rule
// evaluation) to flag groups whose direct or transitive rules depend on
// device-reported facts.
func attachDeviceReportedMembership(ctx context.Context, tx pgx.Tx, items []Group) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(items))
	byID := make(map[string]int, len(items))
	for i, item := range items {
		id, err := canonicalUUID(item.ID)
		if err != nil {
			return ErrUnavailable
		}
		ids[i] = id
		byID[item.ID] = i
	}
	adminAttrs := map[string]bool{}
	var adminIDs []string
	if err := tx.QueryRow(ctx, `SELECT admin_definition_ids::text[] FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`).Scan(&adminIDs); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	for _, id := range adminIDs {
		adminAttrs[id] = true
	}
	rows, err := tx.Query(ctx, `WITH RECURSIVE edges AS (`+secrettarget.GroupReferenceEdgesSQL+`),
		reachable(root_id, source_id) AS (
			SELECT g.id::text, g.id::text FROM unnest($1::uuid[]) AS g(id)
			UNION
			SELECT r.root_id, e.source_id FROM reachable r JOIN edges e ON e.dependent_id = r.source_id
		)
		SELECT DISTINCT r.root_id, fact.value #>> '{}'
		FROM reachable r
		JOIN device_group_rules rule ON rule.group_id::text = r.source_id
		CROSS JOIN LATERAL jsonb_path_query(rule.rule, '$.**.predicate.fact') AS fact(value)`, ids)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var rootID, fact string
		if err := rows.Scan(&rootID, &fact); err != nil {
			return ErrUnavailable
		}
		if idx, ok := byID[rootID]; ok && FactDeviceReported(fact, adminAttrs) {
			items[idx].DeviceReportedMembership = true
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
