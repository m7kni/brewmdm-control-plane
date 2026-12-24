package rotation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

// Custody opens one escrowed PRK. The instance DEK manager implements it; the
// AAD binds the record id, device channel and generation.
type Custody interface {
	OpenMDMFileVaultPRK(ctx context.Context, record, device string, generation int64, sealed brewcrypto.SealedFileVaultSecret) ([]byte, error)
}

var _ Custody = (*brewcrypto.InstanceDEKManager)(nil)

// Materialiser is the connect queue's delivery-time materialiser and result
// observer for RotateFileVaultKey.
type Materialiser struct {
	custody Custody
	enabled bool
}

var (
	_ mdmcommand.SecretMaterialiser   = (*Materialiser)(nil)
	_ mdmcommand.SecretResultObserver = (*Materialiser)(nil)
)

// NewMaterialiser binds the materialiser to FileVault custody and the escrow
// switch. With the switch off every delivery is refused, so a queued
// placeholder parks instead of opening a key.
func NewMaterialiser(custody Custody, enabled bool) (*Materialiser, error) {
	if custody == nil {
		return nil, errors.New("FileVault rotation custody is unavailable")
	}
	return &Materialiser{custody: custody, enabled: enabled}, nil
}

// Materialise builds RotateFileVaultKey inside the selecting transaction from
// the rotation row the command was queued for. The row must still be queued or
// in flight, belong to this enrolment and active device channel, and present
// the escrow record that is still the device's current one, with no anomaly
// open. Only then is the current PRK opened, because Apple requires it as
// FileVaultUnlock.Password; the reply certificate is the epoch recorded at
// request time. Any refusal, including a PRK that does not open, is
// mdmcommand.ErrSecretUnavailable and parks the entry; the placeholder is never
// sent. The returned body goes only into the authenticated response and is
// never stored, logged or audited.
func (m *Materialiser) Materialise(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery) ([]byte, error) {
	if m == nil || !m.enabled || m.custody == nil || tx == nil || d.RequestType != RequestType || d.EnrolmentID == uuid.Nil || d.CommandID == uuid.Nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	commandUUID, err := canonicalid.Read(d.CommandUUID)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var device string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_filevault_rotations WHERE command_id=$1`, d.CommandID).Scan(&device); errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	} else if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return nil, err
	}
	var rotation, enrolment, replyKey uuid.UUID
	var from pgtype.UUID
	var fromGeneration int64
	err = tx.QueryRow(ctx, `SELECT id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id FROM mdm_filevault_rotations WHERE command_id=$1 AND device_channel_id=$2 AND state IN ('queued','in_flight') FOR UPDATE`, d.CommandID, device).Scan(&rotation, &enrolment, &from, &fromGeneration, &replyKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if enrolment != d.EnrolmentID || !from.Valid {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var active bool
	if err = tx.QueryRow(ctx, `SELECT enabled AND NOT checked_out AND user_channel_id IS NULL FROM mdm_enrolments WHERE id=$1 AND device_channel_id=$2`, enrolment, device).Scan(&active); errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
		return nil, mdmcommand.ErrSecretUnavailable
	} else if err != nil {
		return nil, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, device); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return nil, mdmcommand.ErrSecretUnavailable
	} else if err != nil {
		return nil, err
	}
	var sealed brewcrypto.SealedFileVaultSecret
	err = tx.QueryRow(ctx, `SELECT p.dek_generation,p.aad_version,p.nonce,p.ciphertext,p.tag FROM mdm_filevault_prk_escrow p JOIN mdm_filevault_status s ON s.device_channel_id=p.device_channel_id AND s.current_escrow_id=p.id WHERE p.id=$1 AND p.device_channel_id=$2 AND p.prk_generation=$3 AND p.state='current' AND NOT s.anomaly_open FOR SHARE OF p`, uuid.UUID(from.Bytes), device, fromGeneration).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	var certificate []byte
	err = tx.QueryRow(ctx, `SELECT certificate_der FROM mdm_filevault_escrow_keys WHERE id=$1 AND state IN ('active','decrypt_only')`, replyKey).Scan(&certificate)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(certificate) == 0 {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	prk, err := m.custody.OpenMDMFileVaultPRK(ctx, uuid.UUID(from.Bytes).String(), device, fromGeneration, sealed)
	if err != nil || len(prk) == 0 {
		clear(prk)
		return nil, mdmcommand.ErrSecretUnavailable
	}
	defer clear(prk)
	// Go strings cannot be cleared: this conversion lives in process memory until
	// the garbage collector frees it. The caller clears the marshalled body.
	body, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": map[string]any{
		"RequestType":                RequestType,
		"KeyType":                    "personal",
		"FileVaultUnlock":            map[string]any{"Password": string(prk)},
		"ReplyEncryptionCertificate": certificate,
	}})
	if err != nil {
		clear(body)
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_filevault_rotations SET state='in_flight' WHERE id=$1 AND state='queued'`, rotation); err != nil {
		clear(body)
		return nil, err
	}
	return body, nil
}

// ObserveSecretResult settles the rotation an authenticated, in-flight
// RotateFileVaultKey answer belongs to, after ingestion has run in the same
// transaction. An acknowledgement ingestion bound (candidate escrowed, result
// rejected as unknown outcome, or the same key returned) has already left
// queued/in_flight and changes nothing here. An acknowledgement ingestion did
// not consume (the escrow switch was turned off after delivery) may have
// rotated the key, so it is an unknown outcome. An Error or format error is a
// device refusal: the rotation fails and the old key stays current.
func (m *Materialiser) ObserveSecretResult(ctx context.Context, tx pgx.Tx, r mdmcommand.SecretResult) error {
	if m == nil || tx == nil || r.RequestType != RequestType || r.CommandID == uuid.Nil || r.DeviceChannelID == "" || r.ReceivedAt.IsZero() {
		return nil
	}
	now := r.ReceivedAt.UTC()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+r.DeviceChannelID); err != nil {
		return err
	}
	var rotation uuid.UUID
	var fromGeneration int64
	err := tx.QueryRow(ctx, `SELECT id,from_prk_generation FROM mdm_filevault_rotations WHERE command_id=$1 AND device_channel_id=$2 AND enrolment_id=$3 AND state IN ('queued','in_flight') FOR UPDATE`, r.CommandID, r.DeviceChannelID, r.EnrolmentID).Scan(&rotation, &fromGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Status == "Acknowledged" {
		return closeRotation(ctx, tx, r.DeviceChannelID, rotation, fromGeneration, "unknown_outcome", "unknown_outcome", now)
	}
	return closeRotation(ctx, tx, r.DeviceChannelID, rotation, fromGeneration, "failed", "command_failed", now)
}

// closeRotation moves one open rotation to failed or unknown_outcome, audits
// the value-free failure and refreshes the persisted status. unknown_outcome
// keeps the slot occupied and makes the verdict non-recoverable until a
// SecurityInfo created after acknowledged_at decides which key is live
// (r2.1 section 5.3); failed leaves the old key current.
func closeRotation(ctx context.Context, tx pgx.Tx, device string, rotation uuid.UUID, fromGeneration int64, state, failure string, now time.Time) error {
	var query string
	switch state {
	case "failed":
		query = `UPDATE mdm_filevault_rotations SET state='failed',completed_at=$2 WHERE id=$1 AND state IN ('queued','in_flight')`
	case "unknown_outcome":
		query = `UPDATE mdm_filevault_rotations SET state='unknown_outcome',acknowledged_at=$2 WHERE id=$1 AND state IN ('queued','in_flight')`
	default:
		return errors.New("invalid FileVault rotation outcome")
	}
	tag, err := tx.Exec(ctx, query, rotation, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("FileVault rotation outcome did not apply")
	}
	if err = filevault.InvalidateRotationAlarmExamination(ctx, tx, device, rotation); err != nil {
		return err
	}
	var auditID uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-failed',$1,$2,$3::jsonb) RETURNING id`, filevault.AuditSubject(device), now, fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"failure":%q}`, rotation.String(), fromGeneration, failure)).Scan(&auditID); err != nil {
		return err
	}
	if failure == "command_failed" {
		// Wake the existing audit bridge in this same transaction. Other
		// terminal classes retain their existing audit-only semantics.
		intent, err := outbox.AuditEventRecorded(auditID.String())
		if err != nil {
			return err
		}
		if err = outbox.NewPostgresStore().Enqueue(ctx, tx, intent); err != nil {
			return err
		}
	}
	return refreshStatus(ctx, tx, device, now)
}

func toPGUUID(id uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: id, Valid: true} }
