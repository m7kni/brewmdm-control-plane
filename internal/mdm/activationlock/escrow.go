package activationlock

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// MaximumCodeBytes bounds an accepted device-generated code. Apple's codes are
// short dash-grouped strings; anything longer is refused, never truncated.
const MaximumCodeBytes = 128

// plaintextDomain prefixes the sealed plaintext so a bypass-code ciphertext can
// never be opened as, or confused with, another escrow kind sealed under the
// same endpoint-secret purpose.
var plaintextDomain = []byte("brewmdm.mdm-activation-lock-bypass-code/v1:")

var ErrCodeInvalid = errors.New("activation lock bypass code is invalid")

// ValidCode admits a non-empty printable-ASCII code without spaces.
func ValidCode(code []byte) bool {
	if len(code) == 0 || len(code) > MaximumCodeBytes {
		return false
	}
	for _, c := range code {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

// Prepared is a code sealed BEFORE the authenticated result transaction opens,
// so the result transaction never acquires a second pool connection for the
// instance DEK. It carries ciphertext only.
type Prepared struct {
	id     uuid.UUID
	sealed mdmboundary.EscrowCiphertext
}

// Prepare seals one device-supplied code under a fresh escrow record id. The
// caller clears its plaintext copy; Prepare clears its own.
func Prepare(ctx context.Context, custody mdmboundary.EscrowCustody, code []byte) (*Prepared, error) {
	if custody == nil || !ValidCode(code) {
		return nil, ErrCodeInvalid
	}
	plaintext := append(append(make([]byte, 0, len(plaintextDomain)+len(code)), plaintextDomain...), code...)
	defer clear(plaintext)
	id := uuid.New()
	sealed, err := mdmboundary.SealEscrow(ctx, custody, id.String(), plaintext)
	if err != nil {
		return nil, err
	}
	if sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return &Prepared{id: id, sealed: sealed}, nil
}

// open authenticates the record id (AEAD) and the domain prefix and returns a
// plaintext copy the caller must clear.
func open(ctx context.Context, custody mdmboundary.EscrowCustody, id uuid.UUID, sealed mdmboundary.EscrowCiphertext) ([]byte, error) {
	plaintext, err := mdmboundary.OpenEscrow(ctx, custody, id.String(), sealed)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	if !bytes.HasPrefix(plaintext, plaintextDomain) || !ValidCode(plaintext[len(plaintextDomain):]) {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return append([]byte(nil), plaintext[len(plaintextDomain):]...), nil
}

// RecordInput is the authenticated in-flight result the queue already proved.
type RecordInput struct {
	DeviceChannelID string
	EnrolmentID     uuid.UUID
	CommandID       uuid.UUID
	CommandUUID     uuid.UUID
	ReceivedAt      time.Time
}

// Record stores a prepared code inside the caller's authenticated result
// transaction: it replaces any earlier code for the device (Apple: keep the
// device-generated code until a different non-empty one arrives), marks
// custody escrowed and appends the value-free escrow audit event. The queue
// calls it only for an in-flight, acknowledged ActivationLockBypassCode result
// on the device channel.
func Record(ctx context.Context, tx pgx.Tx, prepared *Prepared, input RecordInput) error {
	if tx == nil || prepared == nil || prepared.id == uuid.Nil || input.DeviceChannelID == "" || input.EnrolmentID == uuid.Nil || input.CommandID == uuid.Nil || input.CommandUUID == uuid.Nil || input.ReceivedAt.IsZero() {
		return ErrInvalid
	}
	at := input.ReceivedAt.UTC()
	var platform string
	var generation *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT platform,authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, input.DeviceChannelID).Scan(&platform, &generation)
	if err != nil {
		return err
	}
	if platform != "ios" && platform != "macos" {
		return ErrInvalid
	}
	// A fetch normally follows the sweep's custody row; a missing row is
	// created conservatively from the enrolment's creation so the code is
	// never dropped.
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_activation_lock_custody(device_channel_id,enrolment_id,authentication_generation,platform,window_started_at,window_ends_at,state,updated_at)
SELECT $1,e.id,$5,$3,LEAST(e.created_at,$4::timestamptz),LEAST(e.created_at,$4::timestamptz)+interval '15 days','escrowed',$4 FROM mdm_enrolments e WHERE e.id=$2
ON CONFLICT (device_channel_id) DO NOTHING`, input.DeviceChannelID, input.EnrolmentID, platform, at, generation); err != nil {
		return err
	}
	// The device answered from its current Authenticate generation, so the
	// code it returned is that generation's: custody for it is escrowed.
	if _, err = tx.Exec(ctx, `UPDATE mdm_activation_lock_custody SET state='escrowed',authentication_generation=$3,missed_at=NULL,updated_at=$2 WHERE device_channel_id=$1`, input.DeviceChannelID, at, generation); err != nil {
		return err
	}
	s := prepared.sealed
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_activation_lock_bypass_escrow(id,device_channel_id,enrolment_id,source_command_id,dek_generation,aad_version,nonce,ciphertext,tag,authentication_generation,escrowed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$11,$10)
ON CONFLICT (device_channel_id) DO UPDATE SET id=EXCLUDED.id,enrolment_id=EXCLUDED.enrolment_id,source_command_id=EXCLUDED.source_command_id,
  dek_generation=EXCLUDED.dek_generation,aad_version=EXCLUDED.aad_version,nonce=EXCLUDED.nonce,ciphertext=EXCLUDED.ciphertext,tag=EXCLUDED.tag,
  authentication_generation=EXCLUDED.authentication_generation,escrowed_at=EXCLUDED.escrowed_at`,
		prepared.id, input.DeviceChannelID, input.EnrolmentID, input.CommandID, 1, 1, s.Nonce, s.Ciphertext, s.Tag, at, generation); err != nil {
		return err
	}
	entry, err := audit.NewMDMActivationLockBypassEscrowed(audit.Server(), input.EnrolmentID, input.CommandUUID, at)
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}
