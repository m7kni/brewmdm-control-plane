package secrettarget

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// CustomAttributeFactPrefix joins an attribute predicate to its definition ID.
const CustomAttributeFactPrefix = "custom_attribute."

const accessRulesSQL = `WITH RECURSIVE edges AS (` + GroupReferenceEdgesSQL + `), sources(id) AS (
  SELECT group_id::text FROM user_device_group_scope_groups WHERE device_scope_restricts($1::uuid)
  UNION
  SELECT e.source_id FROM edges e JOIN sources s ON s.id=e.dependent_id
 )
`

type factReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// AccessFacts returns the facts that the actor cannot edit because they
// determine someone's device access. Follow every reference, including
// exclusions. UNION visits a shared source once. A fleet-wide actor has no
// such restrictions. Writers take LockGroupDelivery before authorisation in
// a separate statement so a concurrent scope or rule change is visible here.
func AccessFacts(ctx context.Context, tx factReader, actor string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, accessRulesSQL+` SELECT DISTINCT fact.value #>> '{}' FROM sources s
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

// AccessPredicates returns the tests on one fact across the same access
// groups and exclusions as AccessFacts. The values stay inside the writer.
func AccessPredicates(ctx context.Context, tx pgx.Tx, actor, fact string) ([]AccessPredicate, error) {
	rows, err := tx.Query(ctx, accessRulesSQL+`SELECT DISTINCT p->>'op',COALESCE(p->>'value','')
 FROM sources s JOIN device_group_rules r ON r.group_id::text=s.id
 CROSS JOIN LATERAL jsonb_path_query(r.rule, '$.**.predicate') AS term(p)
 WHERE p->>'fact'=$2`, actor, fact)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[AccessPredicate])
}

type AccessPredicate struct{ Op, Value string }

// AccessFieldHint is shown beside a setting that can determine device access.
const AccessFieldHint = "This field is read-only because changing who can manage devices requires fleet-wide access."

// NameRestricted covers a manual name and, on a Mac, the derived hostname.
func NameRestricted(ctx context.Context, tx pgx.Tx, actor string, withHostname bool) (bool, error) {
	facts, err := AccessFacts(ctx, tx, actor)
	return facts["device_name"] || withHostname && facts["hostname"], err
}
