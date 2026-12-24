package secrettarget

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// CustomAttributeFactPrefix joins an attribute predicate to its definition ID.
const CustomAttributeFactPrefix = "custom_attribute."

// AccessFacts returns the facts that the actor cannot edit because they
// determine someone's device access. Follow every reference, including
// exclusions. UNION visits a shared source once. A fleet-wide actor has no
// such restrictions. Writers take LockGroupDelivery before authorisation in
// a separate statement so a concurrent scope or rule change is visible here.
func AccessFacts(ctx context.Context, tx pgx.Tx, actor string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE edges AS (`+GroupReferenceEdgesSQL+`), sources(id) AS (
  SELECT group_id::text FROM user_device_group_scope_groups WHERE device_scope_restricts($1::uuid)
  UNION
  SELECT e.source_id FROM edges e JOIN sources s ON s.id=e.dependent_id
 )
 SELECT DISTINCT fact.value #>> '{}' FROM sources s
 JOIN device_group_rules r ON r.group_id::text=s.id
 CROSS JOIN LATERAL jsonb_path_query(r.rule, '$.**.predicate.fact') AS fact(value)`, actor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	facts := make(map[string]bool)
	for rows.Next() {
		var fact string
		if err := rows.Scan(&fact); err != nil {
			return nil, err
		}
		facts[fact] = true
	}
	return facts, rows.Err()
}
