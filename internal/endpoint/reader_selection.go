package endpoint

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// ReaderChoice is a hint. Only stage_reader_pair can admit a choice. The
// digest covers the full installation, including revisions and observation,
// so refreshing a target between listing and confirmation cannot retarget it.
type ReaderChoice struct {
	Selection  string `json:"selection"`
	Name       string `json:"name"`
	Serial     string `json:"serial"`
	Enrolment  string `json:"enrolment"`
	Generation string `json:"generation"`
	Profile    string `json:"profile"`
	Apply      string `json:"apply"`
}

type ReaderConfirmation struct {
	Claim      string `json:"claim"`
	Name       string `json:"name"`
	Occurrence string `json:"occurrence"`
	Active     bool   `json:"active"`
}

// ReaderConfirmationCursor is the keyset position of the last confirmation
// on a page. Confirmations are read newest decision first.
type ReaderConfirmationCursor struct {
	DecidedAt time.Time
	Receipt   uuid.UUID
}

const readerCandidates = `WITH candidates AS (
 SELECT coalesce((SELECT max(f.value #>> '{}') FROM mdm_inventory_facts f WHERE f.enrolment_id=e.id
 AND f.path='DeviceInformation/QueryResponses/DeviceName' AND f.request_type='DeviceInformation'),'') AS name,
 coalesce(d.serial_number,'') AS serial,p.profile_identifier AS profile,e.device_channel_id AS channel,
 ROW($1::uuid,i.instance_id,$2::bytea,$3::uuid,NULL,NULL,sha256(convert_to(e.device_channel_id,'UTF8')),e.id,d.authentication_generation,
 a.id,a.generation,a.authority_receipt_id,x.id,p.id,doc.current_revision_id,lib.revision,sha256(convert_to(p.profile_identifier,'UTF8')),
 p.profile_uuid,p.raw_sha256,cfg.id,cr.id,sha256(convert_to(cr.server_token,'UTF8')),act.id,ar.id,sha256(convert_to(ar.server_token,'UTF8')),
 asset.id,sr.id,sha256(convert_to(sr.server_token,'UTF8')),obs.floor)::device_reader_stage AS pin
 FROM mdm_profile_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_profiles p ON p.id=a.desired_profile_id
 JOIN mdm_profile_route_actions x ON x.assignment_id=a.id AND x.generation=a.generation AND x.action='declarative_apply'
 JOIN mdm_declarations cfg ON cfg.id=a.profile_declaration_id AND cfg.id=x.declaration_id
 JOIN mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id
 JOIN mdm_declarations act ON act.identifier=cfg.identifier||'.activation'
 JOIN mdm_declaration_revisions ar ON ar.id=act.current_revision_id
 LEFT JOIN mdm_declarations asset ON asset.identifier=cr.payload->>'ProfileAssetReference'
 LEFT JOIN mdm_declaration_revisions sr ON sr.id=asset.current_revision_id
 LEFT JOIN mdm_profile_documents doc ON doc.assignment_id=a.id
 LEFT JOIN mdm_profile_library_revisions lib ON lib.profile_id=p.id
 CROSS JOIN brewmdm_instance_identity i
 JOIN LATERAL (SELECT max(q.queue_position) AS floor FROM mdm_profile_command_ownership own
 JOIN mdm_enrolment_queue q ON q.id=own.queue_id AND q.enrolment_id=e.id AND q.state='acknowledged'
 JOIN mdm_profile_route_actions o ON o.id=own.action_id AND o.action='declarative_observation' AND o.state='acknowledged'
 WHERE own.assignment_id=a.id AND own.generation=a.generation AND o.profile_list_ownership='declarative_managed'
 AND o.declaration_server_token=x.declaration_server_token AND o.asset_server_token IS NOT DISTINCT FROM x.asset_server_token) obs ON obs.floor IS NOT NULL
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device' AND d.platform='macos'
 AND d.authentication_generation IS NOT NULL AND a.desired_present AND a.desired_route='declarative' AND a.transition_state='effective'
 AND x.state='acknowledged' AND p.archived_at IS NULL AND cfg.archived_at IS NULL AND act.archived_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_agent_device_correlations c WHERE c.device_channel_id=e.device_channel_id AND c.status='verified')
 ), choices AS (SELECT *,encode(sha256(convert_to((to_jsonb(pin)-ARRAY['occurrence_id','key_sha256','approval_receipt_id'])::text,'UTF8')),'hex') AS selection FROM candidates) `

// readerQueueOwner reports whether user may see MDM suggestions and prior
// confirmations. Delegated queue readers never do.
func readerQueueOwner(ctx context.Context, tx pgx.Tx, user string) (bool, error) {
	var roles []authz.Role
	var available bool
	if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT a.role FROM access_assignments a WHERE a.user_id=u.id),
 EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='device_enrollment_approvals'::regclass AND attname='reader_occurrence_id')
 FROM users u WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL`, user).Scan(&roles, &available); err != nil || !available || !slices.ContainsFunc(roles, authz.IsStructuralOwner) {
		return false, err
	}
	return true, nil
}

// ReaderChoiceCursor is the keyset position of the last choice on a page.
// Choices are read in name, serial, profile and selection order.
type ReaderChoiceCursor struct {
	Name      string `json:"name"`
	Serial    string `json:"serial"`
	Profile   string `json:"profile"`
	Selection string `json:"selection"`
}

// ReadReaderChoices returns at most limit choices after the cursor in the
// authorised queue snapshot. The cursor is non-nil only when another page
// follows, so a large fleet cannot fill the first queue page.
func ReadReaderChoices(ctx context.Context, tx pgx.Tx, user string, after *ReaderChoiceCursor, limit int64) ([]ReaderChoice, *ReaderChoiceCursor, error) {
	if limit <= 0 {
		return nil, nil, ErrApprovalUnavailable
	}
	if owner, err := readerQueueOwner(ctx, tx, user); err != nil || !owner {
		return nil, nil, err
	}
	var name, serial, profile, selection pgtype.Text
	if after != nil {
		name, serial = pgtype.Text{String: after.Name, Valid: true}, pgtype.Text{String: after.Serial, Valid: true}
		profile, selection = pgtype.Text{String: after.Profile, Valid: true}, pgtype.Text{String: after.Selection, Valid: true}
	}
	rows, err := tx.Query(ctx, readerCandidates+`SELECT selection,name,serial,(pin).enrolment_id::text,(pin).authentication_generation::text,profile,(pin).apply_action_id::text FROM choices
 WHERE $4::text IS NULL OR (name,serial,profile,selection) > ($4,$5::text,$6::text,$7::text)
 ORDER BY name,serial,profile,selection LIMIT $8`, nil, nil, nil, name, serial, profile, selection, limit+1)
	if err != nil {
		return nil, nil, err
	}
	choices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ReaderChoice])
	if err != nil {
		return nil, nil, err
	}
	if int64(len(choices)) <= limit {
		return choices, nil, nil
	}
	choices = choices[:limit]
	last := choices[len(choices)-1]
	return choices, &ReaderChoiceCursor{Name: last.Name, Serial: last.Serial, Profile: last.Profile, Selection: last.Selection}, nil
}

// ReadReaderConfirmations returns at most limit unwithdrawn confirmations
// decided before after, newest first, in the authorised queue snapshot. The
// cursor is non-nil only when another page follows. Confirmations page on
// their own, so a fleet with many cannot fill every pending-claim page.
func ReadReaderConfirmations(ctx context.Context, tx pgx.Tx, user string, after *ReaderConfirmationCursor, limit int64) ([]ReaderConfirmation, *ReaderConfirmationCursor, error) {
	if limit <= 0 {
		return nil, nil, ErrApprovalUnavailable
	}
	if owner, err := readerQueueOwner(ctx, tx, user); err != nil || !owner {
		return nil, nil, err
	}
	var at pgtype.Timestamptz
	var receipt pgtype.UUID
	if after != nil {
		at, receipt = pgtype.Timestamptz{Time: after.DecidedAt, Valid: true}, pgtype.UUID{Bytes: after.Receipt, Valid: true}
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text,coalesce(m.name,c.proposed_name),a.reader_occurrence_id::text,m.id IS NOT NULL,a.decided_at,a.receipt_id
 FROM device_enrollment_approvals a JOIN device_enrollment_claims c ON c.id=a.claim_id
 LEFT JOIN managed_endpoints m ON m.id=c.reserved_device_id
 WHERE a.reader_occurrence_id IS NOT NULL AND a.reader_withdrawn_at IS NULL
 AND (c.status IN ('approved','consumed') OR (c.status='expired' AND m.id IS NOT NULL))
 AND ($1::timestamptz IS NULL OR (a.decided_at,a.receipt_id) < ($1,$2::uuid))
 ORDER BY a.decided_at DESC,a.receipt_id DESC LIMIT $3`, at, receipt, limit+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var confirmed []ReaderConfirmation
	var last ReaderConfirmationCursor
	var next *ReaderConfirmationCursor
	for rows.Next() {
		if int64(len(confirmed)) == limit {
			next = &ReaderConfirmationCursor{DecidedAt: last.DecidedAt, Receipt: last.Receipt}
			break
		}
		var row ReaderConfirmation
		var decided time.Time
		var id pgtype.UUID
		if err := rows.Scan(&row.Claim, &row.Name, &row.Occurrence, &row.Active, &decided, &id); err != nil {
			return nil, nil, err
		}
		if !id.Valid {
			return nil, nil, ErrApprovalUnavailable
		}
		last = ReaderConfirmationCursor{DecidedAt: decided.UTC(), Receipt: uuid.UUID(id.Bytes)}
		confirmed = append(confirmed, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return confirmed, next, nil
}

func stageReaderSelection(ctx context.Context, tx pgx.Tx, request ApprovalRequest, occurrence, receipt pgtype.UUID) error {
	var channel string
	if err := tx.QueryRow(ctx, readerCandidates+`SELECT channel FROM choices WHERE selection=$4`, nil, nil, nil, request.ReaderSelection).Scan(&channel); err != nil {
		return ErrApprovalConflict
	}
	if ok, err := mdm.TryLockDeviceChannel(ctx, tx, channel); err != nil || !ok {
		return ErrApprovalConflict
	}
	var key []byte
	if err := tx.QueryRow(ctx, `SELECT key_fingerprint FROM device_enrollment_claims WHERE id=$1`, request.ClaimID).Scan(&key); err != nil {
		return ErrApprovalUnavailable
	}
	var staged bool
	if err := tx.QueryRow(ctx, readerCandidates+`SELECT stage_reader_pair($4,NULL,pin) FROM choices WHERE selection=$5 AND channel=$6`, occurrence, key, receipt, request.ClaimID, request.ReaderSelection, channel).Scan(&staged); err != nil || !staged {
		return ErrApprovalConflict
	}
	var event uuid.UUID
	err := tx.QueryRow(ctx, `WITH selection AS MATERIALIZED (SELECT reader_pair_pin($1,NULL) AS pin)
 INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 SELECT 'device.reader-pair.confirmed',$2,c.id,clock_timestamp(),jsonb_build_object('schemaVersion',1,'occurrenceId',(pin).occurrence_id,
 'approvalReceiptId',(pin).approval_receipt_id,'deviceId',c.reserved_device_id,'enrolmentId',(pin).enrolment_id,'authenticationGeneration',(pin).authentication_generation,
 'assignmentId',(pin).assignment_id,'assignmentGeneration',(pin).assignment_generation,'applyActionId',(pin).apply_action_id)||$3::jsonb
 FROM selection JOIN device_enrollment_claims c ON c.id=$1 WHERE (pin).occurrence_id=$4 RETURNING id`, request.ClaimID, request.OwnerUserID, readerActor(request), occurrence).Scan(&event)
	if err != nil || linkReaderAgent(ctx, tx, request, event) != nil {
		return ErrApprovalUnavailable
	}
	return nil
}

func linkReaderAgent(ctx context.Context, tx pgx.Tx, r ApprovalRequest, event uuid.UUID) error {
	if r.Agent == nil {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES($1,$2)`, event, r.Agent.AgentGrant.UseID)
	return err
}

func readerActor(request ApprovalRequest) map[string]string {
	if request.Agent != nil {
		return map[string]string{"agentCredentialId": request.Agent.AgentGrant.TokenID.String()}
	}
	return map[string]string{"sessionId": request.SessionID}
}

func withdrawReader(ctx context.Context, tx pgx.Tx, r ApprovalRequest, session pgtype.UUID) (ApprovalReceipt, error) {
	var receipt ApprovalReceipt
	var use, token pgtype.UUID
	if r.Agent != nil {
		use = pgtype.UUID{Bytes: r.Agent.AgentGrant.UseID, Valid: true}
		token = pgtype.UUID{Bytes: r.Agent.AgentGrant.TokenID, Valid: true}
	}
	var device uuid.UUID
	var status string
	err := tx.QueryRow(ctx, `SELECT reserved_device_id,status FROM device_enrollment_claims WHERE id=$1 AND status IN ('approved','consumed','expired') FOR UPDATE`, r.ClaimID).Scan(&device, &status)
	if err != nil {
		return receipt, ErrApprovalConflict
	}
	receipt.ClaimID, receipt.OwnerUserID, receipt.Decision = r.ClaimID, r.OwnerUserID, r.Decision
	// Date the withdrawal under the endpoint lock that manual binds also take,
	// so reconciliation can order the two decisions. An erased endpoint has no
	// row to lock, and a replay must still answer.
	if _, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device); err != nil {
		return receipt, ErrApprovalUnavailable
	}
	err = tx.QueryRow(ctx, `UPDATE device_enrollment_approvals SET reader_withdrawn_at=clock_timestamp(),
 reader_withdrawal_digest=$3,reader_withdrawal_fingerprint=$4,reader_withdrawal_owner_user_id=$5,
 reader_withdrawal_session_id=$6,reader_withdrawal_agent_use_id=$7
 WHERE claim_id=$1 AND reader_occurrence_id=$2 AND reader_withdrawn_at IS NULL
 RETURNING receipt_id::text,reader_withdrawn_at`, r.ClaimID, r.WithdrawOccurrence, r.IdempotencyDigest, r.RequestFingerprint, r.OwnerUserID, session, use).Scan(&receipt.ReceiptID, &receipt.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// A retry has a fresh agent use, not a new token. Browser retries
		// belong to the original session. Never infer a receipt from a bare
		// withdrawal timestamp or repeat the original link and audit effects.
		err = tx.QueryRow(ctx, `SELECT a.receipt_id::text,a.reader_withdrawn_at
 FROM device_enrollment_approvals a
 WHERE a.claim_id=$1 AND a.reader_occurrence_id=$2 AND a.reader_withdrawn_at IS NOT NULL
 AND a.reader_withdrawal_digest=$3 AND a.reader_withdrawal_fingerprint=$4 AND a.reader_withdrawal_owner_user_id=$5
 AND (a.reader_withdrawal_session_id=$6 OR EXISTS (
   SELECT FROM api_token_audit_events e WHERE e.id=a.reader_withdrawal_agent_use_id AND e.actor_token_id=$7
 ))`, r.ClaimID, r.WithdrawOccurrence, r.IdempotencyDigest, r.RequestFingerprint, r.OwnerUserID, session, token).Scan(&receipt.ReceiptID, &receipt.DecidedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ApprovalReceipt{}, ErrApprovalConflict
		}
		if err != nil {
			return ApprovalReceipt{}, ErrApprovalUnavailable
		}
		return receipt, nil
	}
	if err != nil {
		return ApprovalReceipt{}, decisionWriteError(err)
	}
	phase := "staged"
	if status == "approved" {
		var cleared bool
		if tx.QueryRow(ctx, `SELECT stage_reader_pair($1,$2,NULL)`, r.ClaimID, r.WithdrawOccurrence).Scan(&cleared) != nil || !cleared {
			return receipt, ErrApprovalConflict
		}
	} else {
		phase = "active"
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device).Scan(&locked); err != nil {
			return receipt, ErrApprovalConflict
		}
		var channel string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT device_channel_id FROM mdm_agent_device_correlations WHERE agent_device_id=$1 AND evidence->>'readerOccurrenceId'=$2),'')`, device, r.WithdrawOccurrence).Scan(&channel); err != nil {
			return receipt, ErrApprovalUnavailable
		}
		if channel != "" {
			if ok, err := mdm.TryLockDeviceChannel(ctx, tx, channel); err != nil || !ok {
				return receipt, ErrApprovalConflict
			}
			// Use the same safe, canonical evidence as an uncorrelated read.
			const evidence = `{"basis":"current-correlation-evaluation","tuple":"unavailable"}`
			tag, err := tx.Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none',
 evidence=$4::text::jsonb,evidence_digest=sha256(convert_to($4::text,'UTF8')),evaluated_at=clock_timestamp()
 WHERE agent_device_id=$1 AND device_channel_id=$2 AND evidence->>'readerOccurrenceId'=$3`, device, channel, r.WithdrawOccurrence, evidence)
			if err != nil {
				return receipt, ErrApprovalUnavailable
			}
			if tag.RowsAffected() != 1 {
				return receipt, ErrApprovalConflict
			}
		}
	}
	var event uuid.UUID
	err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('device.reader-pair.withdrawn',$1,$2,clock_timestamp(),jsonb_build_object('schemaVersion',1,'occurrenceId',$3::uuid,'approvalReceiptId',$4::uuid,'deviceId',$5::uuid,'phase',$6::text)||$7::jsonb) RETURNING id`, r.OwnerUserID, r.ClaimID, r.WithdrawOccurrence, receipt.ReceiptID, device, phase, readerActor(r)).Scan(&event)
	if err != nil || linkReaderAgent(ctx, tx, r, event) != nil || auth.RecordAgentResource(ctx, tx, r.ClaimID) != nil {
		return receipt, ErrApprovalUnavailable
	}
	return receipt, nil
}
