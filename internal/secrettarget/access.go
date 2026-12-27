package secrettarget

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// CustomAttributeFactPrefix joins an attribute predicate to its definition ID.
const CustomAttributeFactPrefix = "custom_attribute."

const accessRulesSQL = `WITH RECURSIVE edges AS (` + GroupReferenceEdgesSQL + `), protected_groups AS (
  SELECT group_id FROM access_assignment_groups
  UNION SELECT group_id FROM access_mapping_groups
 ), sources(id) AS (
  SELECT group_id::text FROM protected_groups
  UNION
  SELECT e.source_id FROM edges e JOIN sources s ON s.id=e.dependent_id
 )
`

type factReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// AccessFacts returns the facts that the actor cannot edit because they
// determine someone's device access. Follow every reference, including
// exclusions. UNION visits a shared source once. An unrestricted assignment
// exempts only the facts it can change. Writers take LockGroupDelivery before authorisation in
// a separate statement so a concurrent scope or rule change is visible here.
func AccessFacts(ctx context.Context, tx factReader, actor string) (map[string]bool, error) {
	facts, template, err := readAccessFacts(ctx, tx)
	if err != nil || len(facts) == 0 {
		return facts, err
	}
	includeDependencies(facts, template)
	fleet, err := fleetWriter(ctx, tx, actor)
	if err != nil {
		return nil, err
	}
	for fact := range facts {
		right := authz.FleetMetadataManage
		switch {
		case strings.HasPrefix(fact, CustomAttributeFactPrefix):
			right = authz.CustomAttributesManage
		case fact == "ring":
			right = authz.FleetRingManage
		case fact == "device_name" || fact == NameTemplateKey:
			right = authz.MDMRemoteOperations
		}
		if fleet.HasCompleteCapability(right) {
			delete(facts, fact)
		}
	}
	return facts, nil
}

func fleetWriter(ctx context.Context, tx factReader, actor string) (auth.Principal, error) {
	id, err := uuid.Parse(actor)
	if err != nil {
		return auth.Principal{}, err
	}
	return auth.ReadFleetPrincipal(ctx, tx, id)
}

// Project the template in the same statement as the rules, including on read-only paths.
func readAccessFacts(ctx context.Context, tx factReader) (map[string]bool, string, error) {
	rows, err := tx.Query(ctx, accessRulesSQL+` SELECT DISTINCT fact.value #>> '{}',
 COALESCE((SELECT value #>> '{}' FROM runtime_settings WHERE key=$1),'') FROM sources s
 JOIN device_group_rules r ON r.group_id::text=s.id
 CROSS JOIN LATERAL jsonb_path_query(r.rule, '$.**.predicate.fact') AS fact(value)`, NameTemplateKey)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	facts := map[string]bool{}
	var template string
	for rows.Next() {
		var fact string
		if err := rows.Scan(&fact, &template); err != nil {
			return nil, "", err
		}
		facts[fact] = true
	}
	return facts, template, rows.Err()
}

// AccessPredicates returns the tests on one fact across the same access
// groups and exclusions as AccessFacts. The values stay inside the writer.
func AccessPredicates(ctx context.Context, tx pgx.Tx, actor, fact string) ([]AccessPredicate, error) {
	fleet, err := fleetWriter(ctx, tx, actor)
	right := authz.FleetMetadataRedact
	if fact == "migration_wave" {
		right = authz.DeviceGroupsManage
	}
	if err != nil || fleet.HasCompleteCapability(right) {
		return nil, err
	}
	rows, err := tx.Query(ctx, accessRulesSQL+`SELECT DISTINCT p->>'op',COALESCE(p->>'value','')
 FROM sources s JOIN device_group_rules r ON r.group_id::text=s.id
 CROSS JOIN LATERAL jsonb_path_query(r.rule, '$.**.predicate') AS term(p)
 WHERE p->>'fact'=$1`, fact)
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
	return nameRestricted(facts, withHostname), err
}

// A manual rename supplies the device name. Only a Mac can receive the
// derived host name. Use the same decision for new and queued requests.
func nameRestricted(facts map[string]bool, withHostname bool) bool {
	return facts["device_name"] || withHostname && facts[NameTemplateKey]
}
