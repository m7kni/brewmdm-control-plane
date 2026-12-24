package checkin

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// releaseManagedMigration is called only for an undecided, current migration,
// under the target mutation scope (channel, physical device and enrolment).
// A command offer is not installation evidence. Once recorded, the release
// decision does not change with later offers or acknowledgements.
func releaseManagedMigration(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, now time.Time) (bool, error) {
	var start, activated time.Time
	// A later signed TokenUpdate can leave Setup Assistant without erasing
	// the first waiting observation. Keep that timer, but require current waiting.
	err := tx.QueryRow(ctx, `SELECT s.hold_started_at,m.activated_at FROM mdm_setup_assistant_states s
		JOIN mdm_ade_managed_migrations m ON m.enrolment_id=s.enrolment_id AND m.authentication_generation=s.hold_authentication_generation
		WHERE s.enrolment_id=$1 AND s.hold_authentication_generation=$2
		  AND s.awaiting_configuration AND s.hold_started_at IS NOT NULL`, enrolment, generation).Scan(&start, &activated)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// The store reads only through the transaction; it must not consume a
	// second pool connection while the enrolment is locked.
	settings := runtimesettings.NewStore(nil, runtimesettings.Shipped)
	minutes, err := runtimesettings.ADEMigrationHoldMinutes.Get(ctx, settings.InTx(tx))
	if err != nil {
		return false, err
	}
	limit := start.Add(time.Duration(minutes) * time.Minute)
	locking, err := activationLockPending(ctx, tx, enrolment)
	if err != nil {
		return false, err
	}
	outcome := "incomplete"
	if now.Before(limit) {
		ready, err := migrationRequirementsInstalled(ctx, tx, enrolment, activated)
		if err != nil {
			return false, err
		}
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return false, err
		}
		if now.Before(limit) {
			if !ready || locking {
				return false, nil
			}
			outcome = "ready"
		}
	}
	commandUUID, err := enqueueDeviceConfiguredTx(ctx, tx, enrolment, now)
	if err != nil {
		return false, err
	}
	result, err := tx.Exec(ctx, `UPDATE mdm_ade_managed_migrations
		SET release_outcome=$3,release_command_uuid=$4,released_at=$5
		WHERE enrolment_id=$1 AND authentication_generation=$2 AND released_at IS NULL`, enrolment, generation, outcome, commandUUID, now)
	if err != nil {
		return false, err
	}
	if result.RowsAffected() != 1 {
		return false, errors.New("managed migration decision lost its enrolment")
	}
	return true, nil
}

func migrationRequirementsInstalled(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, activated time.Time) (bool, error) {
	// Keep the existing order: enrolment, then composition head. The current
	// evaluation must accept a set, or confirm the retained accepted set. A
	// rejection can advance evaluated_seq without producing a complete set.
	var evaluated bool
	err := tx.QueryRow(ctx, `SELECT head.evaluated_seq=head.dirty_seq AND evaluation.evaluated_at >= $2
		AND head.retry_after IS NULL AND head.accepted_evaluation_id IS NOT NULL AND head.accepted_generation > 0
		AND ((evaluation.status='selected' AND evaluation.id=head.accepted_evaluation_id AND evaluation.generation=head.accepted_generation)
		  OR (evaluation.status='unchanged' AND evaluation.retained_generation=head.accepted_generation))
		AND jsonb_array_length(evaluation.unit_rejections)=0
		FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation
		  ON evaluation.id=head.latest_evaluation_id AND evaluation.enrolment_id=head.enrolment_id
		WHERE head.enrolment_id=$1 FOR SHARE OF head`, enrolment, activated).Scan(&evaluated)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || !evaluated {
		return false, err
	}
	// A new enrolment can only be in rule-based groups. The composer can
	// settle before any rule has seen it, or before it has expanded a revision
	// that now lists it: until then an accepted set is not known to be whole.
	membership, err := mdmboundary.ReadHeldGroupEvaluation(ctx, tx, enrolment, activated)
	if err != nil || !membership.Settled() {
		return false, err
	}
	// Managed app assignments currently reach devices as DDM declarations.
	// An Apps and Books licence or group intent does not install an app.
	installed, err := declarative.MigrationDeclarationsInstalled(ctx, tx, enrolment)
	if err != nil || !installed {
		return false, err
	}
	installed, err = migrationImperativeProfilesInstalled(ctx, tx, enrolment)
	if err != nil || !installed {
		return false, err
	}
	return migrationCompositionCurrent(ctx, tx, enrolment)
}

// The caller holds the current migration's device and enrolment locks and the
// accepted composition head. Authenticate rotates the generation and clears
// the channel's queue in one transaction; ownership and results cascade from
// that queue. A surviving result in this locked scope belongs to this generation.
func migrationImperativeProfilesInstalled(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	// An accepted present unit missing its assignment or material has an
	// unknown route, not an empty imperative requirement set. Otherwise check
	// all desired imperative assignments using their own delivery generation
	// and immutable profile ID, not the composition generation or timestamps.
	var installed bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT 1 FROM mdm_layer_device_state head
		JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation
		LEFT JOIN mdm_layer_units unit ON unit.enrolment_id=entry.enrolment_id AND unit.compile_unit=entry.compile_unit
		LEFT JOIN mdm_profile_assignments assignment ON assignment.id=unit.profile_assignment_id
		 AND assignment.enrolment_id=unit.enrolment_id AND assignment.desired_present AND assignment.desired_profile_id=unit.profile_id
		WHERE head.enrolment_id=$1 AND entry.desired='present' AND assignment.id IS NULL
	) AND NOT EXISTS (
		SELECT 1 FROM mdm_profile_assignments assignment
		WHERE assignment.enrolment_id=$1 AND assignment.desired_present AND assignment.desired_route='imperative'
		  AND NOT EXISTS (
			SELECT 1 FROM mdm_profile_route_actions action
			JOIN mdm_profile_command_ownership ownership ON ownership.action_id=action.id
			 AND ownership.assignment_id=action.assignment_id AND ownership.generation=action.generation AND ownership.profile_id=action.profile_id
			JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id AND queue.enrolment_id=assignment.enrolment_id
			JOIN mdm_commands command ON command.id=queue.command_id AND command.command_uuid=ownership.command_uuid
			JOIN mdm_command_results result ON result.queue_id=queue.id AND result.enrolment_id=queue.enrolment_id AND result.command_id=queue.command_id
			WHERE action.assignment_id=assignment.id AND action.generation=assignment.generation
			  AND action.profile_id=assignment.desired_profile_id AND action.action='install' AND action.state='acknowledged'
			  AND assignment.blocking_predecessor_queue_id IS NULL
			  AND assignment.transition_state IN ('imperative_install_pending','effective')
			  AND command.request_type='InstallProfile' AND queue.state='acknowledged' AND queue.sent_at IS NOT NULL
			  AND result.status='Acknowledged'
		  )
	)`, enrolment).Scan(&installed)
	return installed, err
}

// Cap the trigger prefix and the number of author rows locked by one decision.
// An incomplete lookup is unknown, not proof that only other targets are dirty.
const migrationCompositionLookupLimit = 256

// migrationCompositionCurrent complements the locked head. Expand deletes
// triggers and dirties affected heads in one transaction: once the head is
// locked, a relevant trigger cannot disappear without first dirtying it.
// The target scope excludes device authors and manual correlation changes.
// Group author locks and the independent correlation row need their own fence.
func migrationCompositionCurrent(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	var correlated, locked bool
	var agent *uuid.UUID
	// The physical device's FOR UPDATE also excludes a first correlation
	// insert via its FK. For an existing row, exclude automatic reconciliation
	// without waiting on it. Distinguish a skipped row from an absent row.
	err := tx.QueryRow(ctx, `WITH target AS MATERIALIZED (
		SELECT c.device_channel_id FROM mdm_enrolments e
		JOIN mdm_agent_device_correlations c USING(device_channel_id) WHERE e.id=$1
	), locked AS (
		SELECT CASE WHEN c.status='verified' THEN c.agent_device_id END AS agent_device_id FROM target JOIN mdm_agent_device_correlations c USING(device_channel_id)
		FOR SHARE OF c SKIP LOCKED
	)
	SELECT EXISTS(SELECT 1 FROM target),EXISTS(SELECT 1 FROM locked),(SELECT agent_device_id FROM locked)`, enrolment).Scan(&correlated, &locked, &agent)
	if err != nil || correlated != locked {
		return false, err
	}
	groups, complete, err := lockMigrationCompositionAuthors(ctx, tx, enrolment, agent)
	if err != nil || !complete {
		return false, err
	}
	// Read a fresh snapshot after the author fences. Inspect a bounded prefix
	// with one extra row to detect overflow, using the same direct, cited and
	// currently targeted group selectors as Expand. The unscoped correlation
	// notification itself expands to no targets; its actual per-channel drift
	// is checked against the settled head instead.
	var current bool
	err = tx.QueryRow(ctx, `WITH pending AS MATERIALIZED (
		SELECT kind,enrolment_id,group_id,assignment_id FROM mdm_layer_triggers ORDER BY id LIMIT $3
	)
	SELECT head.correlation_agent_device_id IS NOT DISTINCT FROM c.agent_device_id
		AND head.correlation_status IS NOT DISTINCT FROM c.status
		AND NOT EXISTS (
			SELECT 1 FROM mdm_layer_group_priorities priority JOIN device_groups g ON g.id=priority.group_id
			WHERE g.id=ANY($2::uuid[]) AND g.current_revision<>priority.last_expanded_revision
		)
		AND (SELECT count(*) FROM pending)<$3
		AND NOT EXISTS (
			SELECT 1 FROM pending p WHERE p.enrolment_id=$1 OR p.group_id=ANY($2::uuid[])
			OR EXISTS (SELECT 1 FROM mdm_layer_enrolment_citations citation
				WHERE citation.enrolment_id=$1 AND citation.cited_kind='assignment' AND citation.cited_id=p.assignment_id)
			OR (p.enrolment_id IS NULL AND p.group_id IS NULL AND p.assignment_id IS NULL AND p.kind<>'correlation_resolution')
		)
	FROM mdm_layer_device_state head JOIN mdm_enrolments e ON e.id=head.enrolment_id
	LEFT JOIN mdm_agent_device_correlations c USING(device_channel_id)
	WHERE head.enrolment_id=$1`, enrolment, groups, migrationCompositionLookupLimit+1).Scan(&current)
	return current, err
}

func lockMigrationCompositionAuthors(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, agent *uuid.UUID) ([]uuid.UUID, bool, error) {
	if agent != nil {
		// Membership revisions insert a new membership with an endpoint FK.
		// This excludes a newly relevant group entering after discovery. An
		// enrolment with no agent is listed by its own id instead, and the
		// caller already holds that enrolment's lock. Do
		// not wait here or below: group writers can already hold a group row
		// while they acquire endpoint or assignment locks.
		var endpoint bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1 FOR UPDATE SKIP LOCKED)`, *agent).Scan(&endpoint)
		if err != nil || !endpoint {
			return nil, false, err
		}
	}
	var groups []uuid.UUID
	err := tx.QueryRow(ctx, `SELECT ARRAY(
		(SELECT cited_id FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group' LIMIT $3)
		UNION
		(SELECT g.id FROM device_group_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
		 WHERE m.endpoint_id=$2 LIMIT $3)
		UNION
		(SELECT g.id FROM device_group_enrolment_memberships m JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
		 WHERE m.enrolment_id=$1 LIMIT $3)
		LIMIT $3
	)`, enrolment, agent, migrationCompositionLookupLimit+1).Scan(&groups)
	if err != nil || len(groups) > migrationCompositionLookupLimit {
		return nil, false, err
	}
	if len(groups) == 0 {
		return groups, true, nil
	}
	// Group creation of a claim and priority authoring lock the group row.
	// Lock it before discovering assignments so no new claim can be added.
	var complete bool
	err = tx.QueryRow(ctx, `SELECT count(*)=cardinality($1::uuid[]) FROM (
		SELECT id FROM device_groups WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE SKIP LOCKED
	) AS locked`, groups).Scan(&complete)
	if err != nil || !complete {
		return nil, false, err
	}
	// Existing group claim revisions and retractions lock the assignment
	// rather than the group. Include all assignments, not just current winners.
	err = tx.QueryRow(ctx, `WITH candidates AS MATERIALIZED (
		SELECT id FROM mdm_layer_assignments WHERE group_id=ANY($1::uuid[]) LIMIT $2
	), locked AS (
		SELECT a.id FROM candidates JOIN mdm_layer_assignments a USING(id) ORDER BY a.id FOR SHARE OF a SKIP LOCKED
	)
	SELECT (SELECT count(*) FROM candidates)<$2
		AND (SELECT count(*) FROM candidates)=(SELECT count(*) FROM locked)`, groups, migrationCompositionLookupLimit+1).Scan(&complete)
	return groups, complete, err
}
