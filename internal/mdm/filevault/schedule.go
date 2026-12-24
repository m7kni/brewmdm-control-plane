package filevault

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// EnqueueSecurityInfo serializes issuance on the enrolment row. A supervisor
// may supply eligible as a scheduling hint, never as authority. The database
// independently resolves current effective FileVault policy, rights and the last
// issued command. Rotation acknowledgement may request an immediate probe.
func EnqueueSecurityInfo(ctx context.Context, pool *pgxpool.Pool, enrolment uuid.UUID, now time.Time, eligible bool) (bool, error) {
	if !eligible || enrolment == uuid.Nil {
		return false, nil
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var device string
	err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND enabled AND NOT checked_out AND user_channel_id IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_enrolments newer WHERE newer.device_channel_id=mdm_enrolments.device_channel_id AND newer.user_channel_id IS NULL AND newer.enabled AND NOT newer.checked_out AND (newer.updated_at,newer.id)>(mdm_enrolments.updated_at,mdm_enrolments.id)) FOR UPDATE`, enrolment).Scan(&device)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	policy, err := readFileVaultPolicy(ctx, tx, enrolment)
	if err != nil {
		return false, err
	}
	if policy.Excluded || !policy.Assigned || !policy.Effective {
		return false, nil
	}
	var mask int64
	if err = tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, enrolment).Scan(&mask); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if err = schema.CheckAccessRight(mask, "AllowQuerySecurity"); err != nil {
		if errors.Is(err, schema.ErrAccessRightInsufficient) {
			return false, nil
		}
		return false, err
	}
	var open bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SecurityInfo' AND q.state IN ('queued','in_flight'))`, enrolment).Scan(&open)
	if err != nil || open {
		return false, err
	}
	verdict, err := ReadVerdict(ctx, tx, device, now)
	if err != nil {
		return false, err
	}
	cadence := 6 * time.Hour
	if verdict.State == "escrowed_verified" {
		cadence = 24 * time.Hour
	}
	// A request immediately after a rotation acknowledgement is permitted even
	// if the ordinary 6h cadence has not elapsed.
	var ack *time.Time
	err = tx.QueryRow(ctx, `SELECT max(acknowledged_at) FROM mdm_filevault_rotations WHERE device_channel_id=$1 AND state IN('awaiting_confirmation','unknown_outcome')`, device).Scan(&ack)
	if err != nil {
		return false, err
	}
	var last *time.Time
	err = tx.QueryRow(ctx, `SELECT max(c.created_at) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='SecurityInfo'`, enrolment).Scan(&last)
	if err != nil {
		return false, err
	}
	if last != nil && now.Sub(*last) < cadence && (ack == nil || !ack.After(*last)) {
		return false, nil
	}
	id, queueID := uuid.New(), uuid.New()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": id.String(), "Command": map[string]any{"RequestType": "SecurityInfo"}})
	if err != nil {
		return false, err
	}
	var position int64
	err = tx.QueryRow(ctx, `SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&position)
	if err != nil {
		return false, err
	}
	err = commandorigin.Insert(ctx, tx, commandorigin.Automatic("escrow observation"), id, id.String(), "SecurityInfo", raw, now.Add(time.Hour))
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'queued')`, queueID, enrolment, id, position)
	if err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

func SweepSecurityInfo(ctx context.Context, pool *pgxpool.Pool, now time.Time, limit int) (int, error) {
	if limit <= 0 || limit > 256 {
		return 0, errors.New("invalid SecurityInfo sweep bound")
	}
	right := schema.AppleAccessRightBits["AllowQuerySecurity"]
	if right <= 0 {
		return 0, schema.ErrAccessRightUnmapped
	}
	rows, err := pool.Query(ctx, `SELECT DISTINCT e.id FROM mdm_enrolments e JOIN mdm_profile_documents d ON d.enrolment_id=e.id AND d.editor_kind='filevault' JOIN mdm_profile_assignments a ON a.id=d.assignment_id OR (a.owner='layer' AND a.enrolment_id=e.id AND a.profile_identifier=d.profile_identifier) JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id LEFT JOIN mdm_filevault_status s ON s.device_channel_id=e.device_channel_id WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND rights.rights_mask & $3 = $3 AND a.desired_present AND a.effective_profile_id=a.desired_profile_id AND a.transition_state='effective' AND NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=e.id AND c.request_type='SecurityInfo' AND q.state IN('queued','in_flight')) AND (COALESCE((SELECT max(c.created_at) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=e.id AND c.request_type='SecurityInfo'),'-infinity'::timestamptz) < $2::timestamptz - CASE WHEN s.state='escrowed_verified' THEN interval '24 hours' ELSE interval '6 hours' END OR EXISTS(SELECT 1 FROM mdm_filevault_rotations r WHERE r.device_channel_id=e.device_channel_id AND r.state IN('awaiting_confirmation','unknown_outcome') AND r.acknowledged_at > COALESCE((SELECT max(c.created_at) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=e.id AND c.request_type='SecurityInfo'),'-infinity'::timestamptz))) ORDER BY e.id LIMIT $1`, limit, now, right)
	if err != nil {
		return 0, err
	}
	var enrolments []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			break
		}
		enrolments = append(enrolments, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return 0, err
	}
	// One failing enrolment must not starve the ones after it in id order.
	count := 0
	var failures error
	for _, id := range enrolments {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(failures, err)
		}
		queued, err := EnqueueSecurityInfo(ctx, pool, id, now, true)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if queued {
			count++
		}
	}
	return count, mdm.TargetFailures(failures)
}
