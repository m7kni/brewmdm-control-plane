package mdm

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// DeviceConfiguredRequestType is the command that releases an ADE device
// waiting in Setup Assistant because its ADE profile set
// await_device_configured.
const DeviceConfiguredRequestType = "DeviceConfigured"

// DeviceConfiguredAutomaticLimit bounds the TokenUpdate producer to the first
// release plus one replacement per enrolment epoch. Every Authenticate clears
// the device channel's queue (ClearMDMQueueForAuthenticate), so the count is
// per authentication generation. A device that answers Error, or an iPhone in
// Lost Mode that parks the command with 12078, therefore cannot grow the queue
// on every TokenUpdate; the Owner release stays available after that.
const DeviceConfiguredAutomaticLimit = 2

// DeviceConfiguredHoldBound is how long an automatic release waits for the
// enrolment's assigned profiles before releasing anyway (#279). It is local
// server policy, never sent to a device, so it is not a protocol limit.
const DeviceConfiguredHoldBound = 30 * time.Minute

// DeviceConfiguredQueue is the enrolment's DeviceConfigured history in the
// current epoch.
type DeviceConfiguredQueue struct {
	// Held: one is queued, in flight or acknowledged, which makes another
	// release redundant. A parked (expired, Lost Mode) or failed entry does not
	// hold the release: the device may still be waiting (BMC-0133.12).
	Held bool
	// Entries counts every DeviceConfigured queued for the enrolment.
	Entries int
}

// ReadDeviceConfiguredQueue reads the enrolment's DeviceConfigured entries.
// Callers that act on the answer hold the enrolment row lock, so it stays
// true until their transaction ends.
func ReadDeviceConfiguredQueue(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (DeviceConfiguredQueue, error) {
	var result DeviceConfiguredQueue
	err := tx.QueryRow(ctx, `
		SELECT COALESCE(bool_or(q.state IN ('queued','in_flight','acknowledged')), false), count(*)
		FROM mdm_enrolment_queue q
		JOIN mdm_commands c ON c.id=q.command_id
		WHERE q.enrolment_id=$1
		  AND c.request_type=$2`, enrolment, DeviceConfiguredRequestType).Scan(&result.Held, &result.Entries)
	return result, err
}

// SetupAssistantState is the latest signed AwaitingConfiguration an ADE
// device-channel enrolment reported in a TokenUpdate.
type SetupAssistantState struct {
	Observed              bool
	AwaitingConfiguration bool
	ObservedAt            time.Time
}

// RecordSetupAssistantState stores the TokenUpdate's AwaitingConfiguration
// for an ADE device-channel enrolment, replacing the previous observation.
//
// The profile hold's clock starts at the first awaiting report of an
// authentication generation and is not moved by a later TokenUpdate, so a
// device repeating TokenUpdate cannot extend the bound. A new Authenticate
// (a wipe and re-enrolment) starts a new hold.
func RecordSetupAssistantState(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, awaiting bool, at time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO mdm_setup_assistant_states AS s(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation)
		SELECT e.id,$2::boolean,$3::timestamptz,CASE WHEN $2::boolean THEN $3::timestamptz END,CASE WHEN $2::boolean THEN d.authentication_generation END
		FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
		WHERE e.id=$1
		ON CONFLICT (enrolment_id) DO UPDATE SET
			awaiting_configuration=EXCLUDED.awaiting_configuration,
			observed_at=EXCLUDED.observed_at,
			hold_started_at=CASE
				WHEN NOT EXCLUDED.awaiting_configuration THEN s.hold_started_at
				WHEN s.hold_started_at IS NOT NULL AND s.hold_authentication_generation IS NOT DISTINCT FROM EXCLUDED.hold_authentication_generation THEN s.hold_started_at
				ELSE EXCLUDED.hold_started_at END,
			hold_authentication_generation=CASE WHEN EXCLUDED.awaiting_configuration THEN EXCLUDED.hold_authentication_generation ELSE s.hold_authentication_generation END`, enrolment, awaiting, at)
	return err
}

// CloseActivationLockHold records that the mdm.ade.activationLock setting may no
// longer ask for a lock in the current Setup Assistant hold (#4378): the device
// is being released, or no request can be made. It runs with every release,
// whatever the setting says, because awaiting_configuration does not change
// until the device's next TokenUpdate and the setting may be turned on later.
//
// With the setting on and no request made, the device record shows the lock as
// unavailable. A hold that is already closed keeps what it recorded. The caller
// holds the enrolment row lock.
func CloseActivationLockHold(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		UPDATE mdm_setup_assistant_states s SET activation_lock_closed_generation=d.authentication_generation,
			activation_lock_unavailable_generation=CASE WHEN d.platform='ios'
				AND EXISTS (SELECT 1 FROM runtime_settings r WHERE r.key='mdm.ade.activationLock' AND r.value='true'::jsonb)
				AND NOT EXISTS (SELECT 1 FROM mdm_activation_lock_server_code_status(e.id) code WHERE code.escrow_current)
				THEN d.authentication_generation ELSE s.activation_lock_unavailable_generation END
		FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
		WHERE s.enrolment_id=$1 AND e.id=s.enrolment_id
		  AND s.hold_authentication_generation=d.authentication_generation
		  AND s.activation_lock_closed_generation IS DISTINCT FROM d.authentication_generation`, enrolment)
	return err
}

// DeviceConfiguredHold is what an automatic release is waiting for.
type DeviceConfiguredHold struct {
	// Active: the enrolment is awaiting configuration in the current
	// authentication generation, with a recorded hold start.
	Active    bool
	StartedAt time.Time
	// UnmetProfiles are the assigned profile identifiers neither acknowledged
	// nor refused, sorted.
	UnmetProfiles []string
	// CompositionPending: the layer composer has not evaluated the enrolment,
	// so UnmetProfiles may be incomplete.
	CompositionPending bool
	// GroupEvaluationPending: the composer has evaluated the enrolment, but
	// its group membership has not settled (ReadHeldGroupEvaluation), so
	// UnmetProfiles may still be incomplete.
	GroupEvaluationPending bool
}

// Settled reports that nothing holds the release.
func (hold DeviceConfiguredHold) Settled() bool {
	return len(hold.UnmetProfiles) == 0 && !hold.CompositionPending && !hold.GroupEvaluationPending
}

// HeldGroupEvaluation says how far group membership has settled for one
// enrolment held at Setup Assistant.
type HeldGroupEvaluation struct {
	// Composed: the layer composer has evaluated the enrolment since the hold
	// began, as the device that now represents it. No rule evaluation counts
	// before that.
	Composed bool
	// RulesEvaluated: every saved group rule has been evaluated over the
	// device since that first composition.
	RulesEvaluated bool
	// RevisionsExpanded: the composer has expanded every current group
	// revision that lists the device, and has seen the agent endpoint, if
	// any, that stands for the enrolment.
	RevisionsExpanded bool
}

// Settled reports that the composer's accepted set reflects the enrolment's
// group membership.
func (evaluation HeldGroupEvaluation) Settled() bool {
	return evaluation.RulesEvaluated && evaluation.RevisionsExpanded
}

// ReadHeldGroupEvaluation reads how far group membership has settled for an
// enrolment held at Setup Assistant since the given time, under the caller's
// enrolment lock.
//
// A device that has just enrolled can only be in rule-based groups, and the
// rules are evaluated on a schedule, so the composer can settle a set that no
// rule has contributed to yet. A rule counts as evaluated once its verdict for
// this enrolment and authentication generation is at least as new as the first
// composition of the hold. That composition can only follow the committed
// enrolment, so a rule evaluation that began after it read the enrolment as it
// now is. A clock reading taken inside the enrolling transaction proves less:
// an evaluation can start after it and still read the state before the commit.
// Only a hold with no composition after it began falls back to its own start.
//
// An enrolment that an active agent endpoint stands for takes its groups from
// the endpoint. The rule evaluation covers every active endpoint in the same
// pass and still marks the held enrolment, with no verdict of its own, so the
// same row shows that the pass ran. Only a composition that saw the endpoint
// counts as the first one then: a rule evaluated earlier was asked about the
// enrolment alone.
func ReadHeldGroupEvaluation(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, since time.Time) (HeldGroupEvaluation, error) {
	var evaluation HeldGroupEvaluation
	err := tx.QueryRow(ctx, `
		SELECT CASE WHEN endpoint.id IS NULL THEN composed.first_at ELSE composed.first_live_at END IS NOT NULL,
			device.authentication_generation IS NULL OR NOT enrolment.enabled OR enrolment.checked_out
			OR enrolment.user_channel_id IS NOT NULL OR NOT EXISTS (
				SELECT 1 FROM device_group_rules saved_rule
				WHERE NOT EXISTS (
					SELECT 1 FROM device_group_enrolment_verdicts verdict
					WHERE verdict.group_id=saved_rule.group_id AND verdict.enrolment_id=enrolment.id
					  AND verdict.authentication_generation=device.authentication_generation
					  AND verdict.evaluated_at>=CASE WHEN composed.first_at IS NULL THEN $2::timestamptz
						WHEN endpoint.id IS NULL THEN composed.first_at ELSE composed.first_live_at END)),
			(endpoint.id IS NULL OR EXISTS (
				SELECT 1 FROM mdm_layer_device_state head
				WHERE head.enrolment_id=enrolment.id AND head.correlation_agent_device_id=endpoint.id))
			AND NOT EXISTS (
				SELECT 1 FROM device_group_memberships membership
				JOIN device_groups member_group ON member_group.id=membership.group_id AND member_group.current_revision=membership.revision
				JOIN mdm_layer_group_priorities priority ON priority.group_id=member_group.id
				WHERE membership.endpoint_id=endpoint.id AND member_group.current_revision<>priority.last_expanded_revision)
			AND NOT EXISTS (
				SELECT 1 FROM device_group_enrolment_memberships membership
				JOIN device_groups member_group ON member_group.id=membership.group_id AND member_group.current_revision=membership.revision
				JOIN mdm_layer_group_priorities priority ON priority.group_id=member_group.id
				WHERE membership.enrolment_id=enrolment.id AND member_group.current_revision<>priority.last_expanded_revision)
		FROM mdm_enrolments enrolment
		JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
		LEFT JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id=enrolment.device_channel_id
			AND correlation.status='verified'
		LEFT JOIN managed_endpoints endpoint ON endpoint.id=correlation.agent_device_id AND endpoint.status='active'
		CROSS JOIN LATERAL (
			SELECT min(evaluation.evaluated_at) AS first_at,
				min(evaluation.evaluated_at) FILTER (WHERE evaluation.targeting='live') AS first_live_at
			FROM mdm_layer_evaluations evaluation
			WHERE evaluation.enrolment_id=enrolment.id AND evaluation.evaluated_at>=$2::timestamptz) composed
		WHERE enrolment.id=$1`, enrolment, since).Scan(&evaluation.Composed, &evaluation.RulesEvaluated, &evaluation.RevisionsExpanded)
	if errors.Is(err, pgx.ErrNoRows) {
		return HeldGroupEvaluation{}, nil
	}
	return evaluation, err
}

// ReadDeviceConfiguredHold reads the hold under the caller's enrolment lock.
//
// Every profile desired on the enrolment counts, whatever its source; apps and
// packages do not. An imperative profile is met by an acknowledged install. A
// declarative one needs its effect observed, because acknowledging the sync
// command says nothing about the profile. Either is met by a device refusal:
// a failed command, an action parked after repeated refusals, or a current
// declaration status of invalid. With the layer composer the set is complete
// only once the enrolment's group membership has settled as well.
func ReadDeviceConfiguredHold(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, layered bool) (DeviceConfiguredHold, error) {
	var hold DeviceConfiguredHold
	err := tx.QueryRow(ctx, `
		SELECT s.hold_started_at
		FROM mdm_setup_assistant_states s
		JOIN mdm_enrolments e ON e.id=s.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
		WHERE s.enrolment_id=$1 AND s.awaiting_configuration AND s.hold_started_at IS NOT NULL
		  AND s.hold_authentication_generation IS NOT DISTINCT FROM d.authentication_generation`, enrolment).Scan(&hold.StartedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeviceConfiguredHold{}, nil
	}
	if err != nil {
		return DeviceConfiguredHold{}, err
	}
	hold.Active = true
	hold.StartedAt = hold.StartedAt.UTC()
	if layered {
		if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM mdm_layer_device_state head WHERE head.enrolment_id=$1 AND head.evaluated_seq>=head.dirty_seq)`, enrolment).Scan(&hold.CompositionPending); err != nil {
			return DeviceConfiguredHold{}, err
		}
		if !hold.CompositionPending {
			membership, err := ReadHeldGroupEvaluation(ctx, tx, enrolment, hold.StartedAt)
			if err != nil {
				return DeviceConfiguredHold{}, err
			}
			hold.GroupEvaluationPending = !membership.Settled()
		}
	}
	rows, err := tx.Query(ctx, `
		WITH invalid_declarations AS (
			SELECT action.id AS action_id
			FROM mdm_profile_assignments assignment
			JOIN mdm_profile_route_actions action ON action.assignment_id=assignment.id AND action.generation=assignment.generation
			JOIN mdm_declarations declaration ON declaration.id=action.declaration_id
			JOIN mdm_declaration_status_facts fact ON fact.enrolment_id=assignment.enrolment_id AND fact.path='management.declarations'
				AND `+statusfacts.UsableStatusFactPredicate("fact")+`
			CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(fact.value->'configurations')='array' THEN fact.value->'configurations' ELSE '[]'::jsonb END) item
			WHERE assignment.enrolment_id=$1 AND action.action='declarative_apply'
			  AND item->>'identifier'=declaration.identifier
			  AND item->>'server-token'=action.declaration_server_token AND item->>'valid'='invalid')
		SELECT assignment.profile_identifier
		FROM mdm_profile_assignments assignment
		WHERE assignment.enrolment_id=$1 AND assignment.desired_present
		  AND assignment.transition_state NOT IN ('effective','failed')
		  AND NOT EXISTS(
			SELECT 1 FROM mdm_profile_route_actions action
			WHERE action.assignment_id=assignment.id AND action.generation=assignment.generation
			  AND action.action IN ('install','declarative_apply')
			  AND (action.state IN ('refused','parked')
				OR (action.action='install' AND action.state='acknowledged')
				OR EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership
					JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id
					WHERE ownership.action_id=action.id AND queue.state='failed')
				OR action.id IN (SELECT action_id FROM invalid_declarations)))
		ORDER BY assignment.profile_identifier`, enrolment)
	if err != nil {
		return DeviceConfiguredHold{}, err
	}
	hold.UnmetProfiles, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return DeviceConfiguredHold{}, err
	}
	return hold, nil
}

// ReadSetupAssistantState reads the latest observation; Observed is false
// when the enrolment never reported one.
func ReadSetupAssistantState(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (SetupAssistantState, error) {
	var result SetupAssistantState
	err := tx.QueryRow(ctx, `SELECT awaiting_configuration,observed_at FROM mdm_setup_assistant_states WHERE enrolment_id=$1`, enrolment).Scan(&result.AwaitingConfiguration, &result.ObservedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SetupAssistantState{}, nil
	}
	if err != nil {
		return SetupAssistantState{}, err
	}
	result.Observed = true
	result.ObservedAt = result.ObservedAt.UTC()
	return result, nil
}
