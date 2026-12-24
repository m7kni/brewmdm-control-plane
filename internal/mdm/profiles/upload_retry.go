package profiles

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// RetryIdenticalLayerUploadTx arms a retry for a still-desired, non-effective
// unit when an identical raw upload arrives with a new idempotency key. It
// covers both recorded device refusals and stalled deliveries with no runnable
// command (cancelled, parked, or acknowledged declarative apply without effect).
// The reconciler still owns delivery and rechecks authority.
func RetryIdenticalLayerUploadTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, source uuid.UUID, revision int64, session auth.Session) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var assignment, action uuid.UUID
	var generation, retryFromPosition int64
	var route string
	err := tx.QueryRow(ctx, `SELECT a.id,action.id,a.generation,a.desired_route,issue.failed_queue_position
FROM mdm_layer_device_state head
JOIN mdm_layer_units u ON u.enrolment_id=head.enrolment_id
JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id AND a.enrolment_id=u.enrolment_id
JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id AND receipt.assignment_id=a.id AND receipt.generation=a.generation
 AND receipt.authority='layer_composition' AND receipt.desired_present AND receipt.desired_profile_id=a.desired_profile_id
JOIN mdm_profile_delivery_issues issue ON issue.assignment_id=a.id AND issue.state IN ('failed','parked')
JOIN mdm_profile_route_actions action ON action.id=issue.action_id AND action.generation=a.generation
WHERE head.enrolment_id=$1 AND a.owner='layer' AND a.desired_present AND a.blocking_predecessor_queue_id IS NULL
AND u.authority_generation=a.layer_generation AND u.authority_generation<=head.accepted_generation
AND a.transition_state IN ('imperative_install_pending','declarative_apply_pending','failed')
AND (a.effective_profile_id IS DISTINCT FROM a.desired_profile_id OR a.effective_route IS DISTINCT FROM a.desired_route)
AND ((a.desired_route='imperative' AND action.action IN ('install','install_observation'))
  OR (a.desired_route='declarative' AND action.action IN ('declarative_apply','declarative_observation')))
AND EXISTS(SELECT 1 FROM mdm_layer_generation_entries entry WHERE entry.enrolment_id=head.enrolment_id
 AND entry.generation=head.accepted_generation AND entry.compile_unit=u.compile_unit AND entry.desired='present'
 AND entry.source_assignment_id=$2 AND entry.source_revision=$3 AND entry.selector_kind='device')
AND NOT EXISTS(SELECT 1 FROM mdm_layer_generation_entries entry WHERE entry.enrolment_id=head.enrolment_id
 AND entry.generation=head.accepted_generation AND entry.compile_unit=u.compile_unit AND entry.desired='present' AND entry.targeting='carried-forward')
ORDER BY issue.failed_queue_position DESC,action.id LIMIT 1 FOR UPDATE OF a,action`, enrolment, source, revision).Scan(&assignment, &action, &generation, &route, &retryFromPosition)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT a.id,action.id,a.generation,a.desired_route,latest.queue_position
FROM mdm_layer_device_state head
JOIN mdm_layer_units u ON u.enrolment_id=head.enrolment_id
JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id AND a.enrolment_id=u.enrolment_id
JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id AND receipt.assignment_id=a.id AND receipt.generation=a.generation
 AND receipt.authority='layer_composition' AND receipt.desired_present AND receipt.desired_profile_id=a.desired_profile_id
JOIN mdm_profile_route_actions action ON action.assignment_id=a.id AND action.generation=a.generation
JOIN LATERAL (
 SELECT q.state,q.queue_position FROM mdm_profile_command_ownership owned
 JOIN mdm_enrolment_queue q ON q.id=owned.queue_id WHERE owned.action_id=action.id
 ORDER BY q.queue_position DESC LIMIT 1
) latest ON true
WHERE head.enrolment_id=$1 AND a.owner='layer' AND a.desired_present AND a.blocking_predecessor_queue_id IS NULL
AND u.authority_generation=a.layer_generation AND u.authority_generation<=head.accepted_generation
AND a.transition_state IN ('imperative_install_pending','declarative_apply_pending','failed')
AND (a.effective_profile_id IS DISTINCT FROM a.desired_profile_id OR a.effective_route IS DISTINCT FROM a.desired_route)
AND action.manual_retry_from_position IS DISTINCT FROM latest.queue_position
AND NOT EXISTS(SELECT 1 FROM mdm_profile_command_ownership owned JOIN mdm_enrolment_queue q ON q.id=owned.queue_id
 WHERE owned.assignment_id=a.id AND owned.generation=a.generation AND q.state IN ('queued','in_flight'))
AND (
 (((a.desired_route='imperative' AND action.action='install' AND (latest.state IN ('cancelled','parked') OR action.state='parked'))
   OR (a.desired_route='declarative' AND action.action='declarative_apply' AND (latest.state IN ('cancelled','parked') OR action.state IN ('parked','acknowledged'))))
  AND NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions obs WHERE obs.assignment_id=a.id AND obs.generation=a.generation AND obs.action IN ('install_observation','declarative_observation')))
 OR (a.desired_route='imperative' AND action.action='install_observation' AND (latest.state IN ('cancelled','parked') OR action.state='parked'))
 OR (a.desired_route='declarative' AND action.action='declarative_observation' AND (latest.state IN ('cancelled','parked') OR action.state='parked'))
)
AND EXISTS(SELECT 1 FROM mdm_layer_generation_entries entry WHERE entry.enrolment_id=head.enrolment_id
 AND entry.generation=head.accepted_generation AND entry.compile_unit=u.compile_unit AND entry.desired='present'
 AND entry.source_assignment_id=$2 AND entry.source_revision=$3 AND entry.selector_kind='device')
AND NOT EXISTS(SELECT 1 FROM mdm_layer_generation_entries entry WHERE entry.enrolment_id=head.enrolment_id
 AND entry.generation=head.accepted_generation AND entry.compile_unit=u.compile_unit AND entry.desired='present' AND entry.targeting='carried-forward')
ORDER BY latest.queue_position DESC,action.id LIMIT 1 FOR UPDATE OF a,action`, enrolment, source, revision).Scan(&assignment, &action, &generation, &route, &retryFromPosition)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return armProfileRetryTx(ctx, tx, audit.NewPostgresAppender(), session, action, assignment, generation, route, retryFromPosition)
}
