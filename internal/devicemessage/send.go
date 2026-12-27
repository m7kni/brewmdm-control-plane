package devicemessage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

// ErrSendConflict means there is no eligible, bounded audience, or a retry changed the request.
var ErrSendConflict = errors.New("notice send conflicts with the audience or previous request")

var errConcurrentSend = errors.New("concurrent notice send")

// Target identifies one Mac, iPhone or iPad, or a device group. Group membership is captured at send time.
type Target struct{ Kind, ID string }

// SendInput contains only literal display text. DeadlineText does not schedule work.
type SendInput struct {
	Title        string  `json:"title"`
	Body         string  `json:"body"`
	DeadlineText *string `json:"deadlineText"`
}

// SendResult reports the queued message, not device receipt or local display.
type SendResult struct {
	ID              string    `json:"id"`
	SentAt          time.Time `json:"sentAt"`
	Recipients      int64     `json:"recipients"`
	ExcludedMembers int64     `json:"excludedMembers"`
}

// Send records one message and its recipients atomically. Exact retries return the original send.
func (s *Service) Send(ctx context.Context, actor auth.Session, target Target, input SendInput, key string) (SendResult, error) {
	if (target.Kind != "device" && target.Kind != "group") || !canonicalid.Valid(target.ID) || key == "" ||
		!utf8.ValidString(input.Title) || !utf8.ValidString(input.Body) || input.DeadlineText != nil && !utf8.ValidString(*input.DeadlineText) {
		return SendResult{}, ErrInvalid
	}
	user, session, err := auth.OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return SendResult{}, ErrForbidden
	}
	payload, err := json.Marshal(struct {
		Target
		SendInput
	}{target, input})
	if err != nil {
		return SendResult{}, ErrInvalid
	}
	fingerprint := sha256.Sum256(payload)
	digest := auth.OperationDigest(actor, "brewmdm.device-message.send/v1\x00"+user.String()+"\x00"+key)
	var out SendResult
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireNoticeAccess(ctx, tx, actor, user, session, now, authz.OperationsCreate); err != nil {
			return err
		}
		out, err = readSend(ctx, tx, digest, fingerprint)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		out, err = insertSend(ctx, tx, user, session, target, input, now, digest, fingerprint)
		if errors.Is(err, errConcurrentSend) {
			// Only an idempotency conflict is replayable, never a failed audit write.
			out, err = readSend(ctx, tx, digest, fingerprint)
		}
		return err
	})
	if err != nil {
		return SendResult{}, classify(err)
	}
	return out, nil
}

// ListForDevice reads the recent companion messages queued for one device, with
// server delivery times and each local user's recorded display and acknowledgement
// receipts.
func (s *Service) ListForDevice(ctx context.Context, actor auth.Session, deviceID string) ([]DeviceMessageRecord, error) {
	if !canonicalid.Valid(deviceID) {
		return nil, ErrInvalid
	}
	user, session, err := auth.OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return nil, ErrForbidden
	}
	id := uuid.MustParse(deviceID)
	records := []DeviceMessageRecord{}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireNoticeAccess(ctx, tx, actor, user, session, now, authz.OperationsRead); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1) OR EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1)`, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT m.id,m.title,m.body,m.deadline_text,m.created_at,m.expires_at,m.withdrawn_at,r.delivered_at,m.recipient_count,m.members_without_agent,r.read_at
 FROM (SELECT message_id,delivered_at,NULL::timestamptz AS read_at FROM device_message_recipients WHERE device_id=$1
  UNION ALL SELECT message_id,delivered_at,read_at FROM mdm_app_notice_recipients WHERE enrolment_id=$1) r
 JOIN device_messages m ON m.id=r.message_id
 ORDER BY m.created_at DESC,m.id DESC LIMIT $2`, id, wire.CompanionNoticesV1DeviceMessages)
		if err != nil {
			return err
		}
		ids := []uuid.UUID{}
		indexByID := map[uuid.UUID]int{}
		collected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DeviceMessageRecord, error) {
			var record DeviceMessageRecord
			var messageID uuid.UUID
			if err := row.Scan(
				&messageID, &record.Title, &record.Body, &record.DeadlineText,
				&record.SentAt, &record.ExpiresAt, &record.WithdrawnAt, &record.DeliveredAt,
				&record.Recipients, &record.ExcludedMembers, &record.ReadAt,
			); err != nil {
				return DeviceMessageRecord{}, err
			}
			record.ID = messageID.String()
			record.SentAt = record.SentAt.UTC()
			record.ExpiresAt = record.ExpiresAt.UTC()
			record.WithdrawnAt = utc(record.WithdrawnAt)
			record.DeliveredAt = utc(record.DeliveredAt)
			record.ReadAt = utc(record.ReadAt)
			record.Receipts = []DeviceMessageReceipt{}
			indexByID[messageID] = len(ids)
			ids = append(ids, messageID)
			return record, nil
		})
		if err != nil {
			return err
		}
		records = append(records, collected...)
		if len(ids) == 0 {
			return nil
		}
		receiptRows, err := tx.Query(ctx, `SELECT message_id,local_uid,displayed_at,acknowledged_at
 FROM device_message_receipts
 WHERE device_id=$1 AND message_id=ANY($2::uuid[])
 ORDER BY message_id,local_uid`, id, ids)
		if err != nil {
			return err
		}
		defer receiptRows.Close()
		for receiptRows.Next() {
			var messageID uuid.UUID
			var receipt DeviceMessageReceipt
			if err := receiptRows.Scan(&messageID, &receipt.LocalUID, &receipt.DisplayedAt, &receipt.AcknowledgedAt); err != nil {
				return err
			}
			receipt.DisplayedAt = receipt.DisplayedAt.UTC()
			receipt.AcknowledgedAt = utc(receipt.AcknowledgedAt)
			if index, ok := indexByID[messageID]; ok {
				records[index].Receipts = append(records[index].Receipts, receipt)
			}
		}
		return receiptRows.Err()
	})
	if err != nil {
		return nil, classify(err)
	}
	return records, nil
}

func requireNoticeAccess(ctx context.Context, tx pgx.Tx, actor auth.Session, user, session uuid.UUID, now time.Time, capability authz.Capability) error {
	admitted, delegated := auth.AdmittedAgent(ctx)
	if delegated != (actor.AgentGrant != nil) {
		return ErrForbidden
	}
	var err error
	if delegated {
		if admitted.UserID != actor.UserID || *admitted.AgentGrant != *actor.AgentGrant {
			return ErrForbidden
		}
		err = auth.RequireAgentGrant(ctx, tx, actor, capability, capability == authz.OperationsCreate)
	} else if capability == authz.OperationsRead {
		err = auth.RequireSessionCapabilityRead(ctx, tx, user, session, now, capability)
	} else {
		err = auth.RequireRoutineSessionCapability(ctx, tx, user, session, now, capability)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

func readSend(ctx context.Context, tx pgx.Tx, digest, fingerprint [sha256.Size]byte) (SendResult, error) {
	var out SendResult
	var id uuid.UUID
	var stored []byte
	if err := tx.QueryRow(ctx, `SELECT id,created_at,recipient_count,members_without_agent,request_fingerprint FROM device_messages WHERE idempotency_digest=$1`, digest[:]).Scan(&id, &out.SentAt, &out.Recipients, &out.ExcludedMembers, &stored); err != nil {
		return SendResult{}, err
	}
	if !bytes.Equal(stored, fingerprint[:]) {
		return SendResult{}, ErrSendConflict
	}
	out.ID, out.SentAt = id.String(), out.SentAt.UTC()
	return out, nil
}

func insertSend(ctx context.Context, tx pgx.Tx, user, session uuid.UUID, target Target, input SendInput, now time.Time, digest, fingerprint [sha256.Size]byte) (SendResult, error) {
	id := uuid.New()
	deadline := now.AddDate(0, 0, wire.CompanionNoticesV1ExpiryMaximumDays)
	// Use the delivery decoder to reject any text that would poison a recipient's inbox.
	if _, err := encodeQuerySuccess(Notices{Messages: []DeviceMessage{{
		ID: id.String(), Title: input.Title, Body: input.Body, DeadlineText: input.DeadlineText, SentAt: now, ExpiresAt: deadline,
	}}, PendingChanges: PendingChanges{OSUpdateState: OSUpdatesNotEnrolled, OSUpdates: []OSUpdate{}, Operations: []Operation{}}}); err != nil {
		return SendResult{}, ErrInvalid
	}
	targetID := uuid.MustParse(target.ID)
	name, recipients, apps, generations, excluded, err := noticeRecipients(ctx, tx, target.Kind, targetID)
	if err != nil {
		return SendResult{}, err
	}
	total := len(recipients) + len(apps)
	if total == 0 || total > wire.CompanionNoticesV1MaximumRecipients {
		return SendResult{}, ErrSendConflict
	}
	// The message row is the send record. For a bearer there is no browser session;
	// the existing credential-use ledger links to the message, in this transaction.
	if err := tx.QueryRow(ctx, `INSERT INTO device_messages(id,target_kind,target_id,target_name,title,body,deadline_text,recipient_count,members_without_agent,created_by_user_id,created_by_session_id,created_at,expires_at,idempotency_digest,request_fingerprint)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT (idempotency_digest) DO NOTHING RETURNING id`,
		id, target.Kind, targetID, name, input.Title, input.Body, input.DeadlineText, total, excluded, user,
		uuid.NullUUID{UUID: session, Valid: session != uuid.Nil}, now, deadline, digest[:], fingerprint[:]).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SendResult{}, errConcurrentSend
		}
		return SendResult{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_message_recipients(message_id,device_id) SELECT $1,unnest($2::uuid[])`, id, recipients); err != nil {
		return SendResult{}, err
	}
	if len(apps) != 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_app_notice_recipients(message_id,enrolment_id,authentication_generation)
 SELECT $1,app.enrolment,app.generation FROM unnest($2::uuid[],$3::uuid[]) AS app(enrolment,generation)`, id, apps, generations); err != nil {
			return SendResult{}, err
		}
	}
	if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
		return SendResult{}, err
	}
	entry, err := audit.NewDeviceMessageSent(user, id, target.Kind, targetID, now)
	if err != nil {
		return SendResult{}, err
	}
	if actor, delegated := auth.AdmittedAgent(ctx); delegated {
		ctx = audit.WithAgentUse(ctx, actor.AgentGrant.UseID)
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return SendResult{}, err
	}
	return SendResult{ID: id.String(), SentAt: now.UTC(), Recipients: int64(total), ExcludedMembers: excluded}, nil
}

// noticeRecipients resolves a target to Macs by their agent endpoint and to
// iPhones and iPads by the enrolment whose management app can read a notice.
// generations holds the authentication of each app recipient as it was chosen,
// so that a device that authenticates again meanwhile is not sent the notice.
func noticeRecipients(ctx context.Context, tx pgx.Tx, kind string, id uuid.UUID) (name string, ids, apps, generations []uuid.UUID, excluded int64, err error) {
	if kind == "device" {
		err = tx.QueryRow(ctx, `SELECT name FROM managed_endpoints WHERE id=$1 AND status='active' AND platform='macos'`, id).Scan(&name)
		if !errors.Is(err, pgx.ErrNoRows) {
			return name, []uuid.UUID{id}, nil, nil, 0, err
		}
		// An iPhone or iPad whose app has never signed in has no one to read it.
		// A User Enrolment reports no serial number, so its enrolment names it.
		err = tx.QueryRow(ctx, `SELECT COALESCE(NULLIF(d.serial_number,''),e.id::text),ARRAY(SELECT d.authentication_generation WHERE `+appRecipientSQL+`) FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=$1 AND d.platform='ios'`, id).Scan(&name, &generations)
		if err == nil && len(generations) == 1 {
			apps = []uuid.UUID{id}
		}
	} else {
		// Read the group head, membership and exclusions in one statement snapshot.
		var enrolments int64
		err = tx.QueryRow(ctx, `SELECT g.name,
 ARRAY(SELECT e.id FROM device_group_memberships m JOIN managed_endpoints e ON e.id=m.endpoint_id
       WHERE m.group_id=g.id AND m.revision=g.current_revision AND e.status='active' AND e.platform='macos' ORDER BY e.id LIMIT $2),
 ARRAY(SELECT e.id FROM device_group_enrolment_memberships m JOIN mdm_enrolments e ON e.id=m.enrolment_id
       JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
       WHERE m.group_id=g.id AND m.revision=g.current_revision AND `+appRecipientSQL+` ORDER BY e.id LIMIT $2),
 ARRAY(SELECT d.authentication_generation FROM device_group_enrolment_memberships m JOIN mdm_enrolments e ON e.id=m.enrolment_id
       JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
       WHERE m.group_id=g.id AND m.revision=g.current_revision AND `+appRecipientSQL+` ORDER BY e.id LIMIT $2),
 (SELECT count(*) FROM device_group_enrolment_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision),
 (SELECT count(*) FROM device_group_memberships m JOIN managed_endpoints e ON e.id=m.endpoint_id
       WHERE m.group_id=g.id AND m.revision=g.current_revision AND (e.status<>'active' OR e.platform IS DISTINCT FROM 'macos'))
 FROM device_groups g WHERE g.id=$1`, id, wire.CompanionNoticesV1MaximumRecipients+1).Scan(&name, &ids, &apps, &generations, &enrolments, &excluded)
		excluded += enrolments - int64(len(apps))
	}
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return
}
