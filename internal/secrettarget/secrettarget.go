// Package secrettarget holds the rules shared by the services that decide who a
// protected device group reaches: the writer and delivery lease, roster
// eligibility, group rule dependencies and automatic agent rollouts.
//
// An endpoint secret is delivered to the current members of the groups it
// targets, and a live self-service offer that needs no approval (#1573) queues an
// install on whichever current member asks.
//
// It is its own package because services that internal/groups or its tests use
// need these rules, and must not import internal/groups.
package secrettarget

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DeviceGroupFact names the predicate that reads another group's published roster.
const DeviceGroupFact = "device_group"

// Assigned directory facts come from the current verified holder's SCIM record.
const (
	AssignedDirectoryGroupFact      = "assigned_directory_group"
	AssignedDirectoryDepartmentFact = "assigned_directory_department"
	AssignedDirectoryTitleFact      = "assigned_directory_title"
)

// GroupReferenceEdgesSQL reads direct rule dependencies, using the stable
// group ID rather than its name. The two IDs are text so a missing group
// does not turn the edge into an invalid UUID cast.
const GroupReferenceEdgesSQL = `SELECT rule.group_id::text AS dependent_id, term.value #>> '{}' AS source_id
	FROM device_group_rules AS rule
	CROSS JOIN LATERAL jsonb_path_query(rule.rule, '$.**.predicate ? (@.fact == "` + DeviceGroupFact + `").value') AS term(value)`

// GroupDependentsCTE includes the input group and every group whose rule can
// reach it. An ordinary group inherits the protections of its dependants.
const GroupDependentsCTE = `WITH RECURSIVE edges AS (` + GroupReferenceEdgesSQL + `), dependants(id) AS (
	SELECT $1::uuid::text
	UNION
	SELECT edge.dependent_id FROM edges AS edge JOIN dependants ON dependants.id=edge.source_id
) `

// AgentRolloutKeyPrefix starts the settings key of one device group's automatic
// agent rollout; internal/runtimesettings owns the setting and its value. It is
// here because that package imports the endpoint secret service, which must
// find the rollouts that add agents to a group it targets.
const AgentRolloutKeyPrefix = "mdm.agentRollout.g"

// AgentRolloutInto returns the name of a group whose enabled automatic agent
// rollout adds new agents to groupID, or to a group that groupID's rule takes
// in, and "" when there is none. A group may be its own rollout's target. The
// setting of a deleted group takes no part. Call it holding LockGroupWriter,
// which saving a rollout holds too, so neither can miss the other.
func AgentRolloutInto(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) (string, error) {
	var source string
	err := tx.QueryRow(ctx, `WITH RECURSIVE edges AS (`+GroupReferenceEdgesSQL+`), feeders(id) AS (
			SELECT $1::uuid::text
			UNION
			SELECT edge.source_id FROM edges AS edge JOIN feeders ON feeders.id=edge.dependent_id
		)
		SELECT source.name FROM runtime_settings AS setting
		JOIN device_groups AS source ON setting.key = $2 || replace(source.id::text, '-', '')
		JOIN feeders ON feeders.id = setting.value->>1
		WHERE setting.value->0 = 'true'::jsonb
		ORDER BY source.name, source.id LIMIT 1`, groupID, AgentRolloutKeyPrefix).Scan(&source)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return source, err
}
