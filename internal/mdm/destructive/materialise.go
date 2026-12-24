package destructive

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// errMaterialiseUnavailable is an infrastructure failure: the delivery rolls
// back and the device retries on its next connect. It names no secret.
var errMaterialiseUnavailable = errors.New("destructive command delivery is unavailable")

// UnlockEscrowRecordID is the deterministic record identity under which
// check-in escrows a device channel's UnlockToken (it matches the check-in
// writer's derivation, which a test pins).
func UnlockEscrowRecordID(deviceChannelID string) uuid.UUID {
	return uuid.NewHash(sha256.New(), uuid.NameSpaceURL, []byte("https://brewmdm.app/mdm/escrow/unlock/"+deviceChannelID), 8)
}

// Materialiser builds secret-bearing destructive bodies at delivery: ClearPasscode
// from the current epoch's UnlockToken, Mac Lock from its sealed body, and ADE
// Return to Service from the authorised handoff's exact stored Wi-Fi profile.
type Materialiser struct {
	profileManager *brewcrypto.InstanceDEKManager
	pool           *pgxpool.Pool
	factory        *brewcrypto.TxCipherFactory
}

func NewMaterialiser(pool *pgxpool.Pool, factory *brewcrypto.TxCipherFactory) (*Materialiser, error) {
	if pool == nil || factory == nil || factory.InstanceID() == "" {
		return nil, ErrUnavailable
	}
	return &Materialiser{pool: pool, factory: factory}, nil
}

var _ mdmcommand.SecretMaterialiser = (*Materialiser)(nil)

// Materialise runs inside the selecting transaction, which holds the queue
// entry. A refusal is mdmcommand.ErrSecretUnavailable and parks the entry.
func (m *Materialiser) Materialise(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery) ([]byte, error) {
	if m == nil || tx == nil || d.EnrolmentID == uuid.Nil || d.QueueID == uuid.Nil || d.CommandID == uuid.Nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	commandUUID, err := canonicalid.Read(d.CommandUUID)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	switch d.RequestType {
	case CommandClearPasscode:
		return m.clearPasscode(ctx, tx, d.EnrolmentID, commandUUID)
	case CommandDeviceLock:
		return m.sealedBody(ctx, tx, d, commandUUID)
	case CommandEraseDevice:
		if d.ProfileReturnSigner() != nil {
			return m.materialiseProfileReturn(ctx, tx, d, commandUUID)
		}
		return materialiseADEReturn(ctx, tx, d, commandUUID)
	default:
		return nil, mdmcommand.ErrSecretUnavailable
	}
}

// clearPasscode re-proves eligibility against the canonical target and reads
// the channel's unlock escrow. Authenticate deletes that escrow and clears the
// queue in the transaction that starts a new epoch, so a row present now was
// sent by the current enrolment; a missing row parks the command.
func (m *Materialiser) clearPasscode(ctx context.Context, tx pgx.Tx, enrolment, commandUUID uuid.UUID) ([]byte, error) {
	var channel string
	var enabled, checkedOut bool
	err := tx.QueryRow(ctx, `SELECT device_channel_id,enabled,checked_out FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel, &enabled, &checkedOut)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!enabled || checkedOut) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return nil, mdmcommand.ErrSecretUnavailable
	} else if err != nil {
		return nil, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if iosdestructive.Eligible(CommandClearPasscode, target) != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var id uuid.UUID
	var sealed brewcrypto.SealedEndpointSecret
	err = tx.QueryRow(ctx, `SELECT id,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock' FOR SHARE`, channel).Scan(&id, &sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if id != UnlockEscrowRecordID(channel) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	token, err := m.open(ctx, id, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(token)
	body, _, err := iosdestructive.MaterialiseClearPasscode(target, commandUUID, token)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	defer body.Destroy()
	return body.Bytes(), nil
}

// sealedBody opens a Mac Lock body sealed at enqueue under its queue entry and
// checks it is the selected command before returning it.
func (m *Materialiser) sealedBody(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery, commandUUID uuid.UUID) ([]byte, error) {
	var sealed brewcrypto.SealedEndpointSecret
	err := tx.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_sealed_command_bodies WHERE queue_id=$1 AND command_id=$2`, d.QueueID, d.CommandID).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	body, err := m.open(ctx, d.QueueID, sealed)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if plist.Unmarshal(body, &envelope) != nil || envelope.CommandUUID != commandUUID.String() || envelope.Command.RequestType != d.RequestType {
		clear(body)
		return nil, mdmcommand.ErrSecretUnavailable
	}
	return body, nil
}

func (m *Materialiser) open(ctx context.Context, record uuid.UUID, sealed brewcrypto.SealedEndpointSecret) ([]byte, error) {
	bounded, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	var plaintext []byte
	// Once the instance DEK has opened in this scope, a failure to open the
	// record is the record's own: ciphertext that does not authenticate under
	// its identity, or empty plaintext. That is permanent and parks the entry.
	// A resource, database, timeout or key-resolution failure before that point
	// stays retryable.
	var dekOpened, recordRefused bool
	err := txentry.WithinEnvelopeResources(bounded, m.pool, m.factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
		cipher, e := m.factory.Open(bounded, scope)
		if e != nil {
			return e
		}
		defer cipher.Close()
		dekOpened = true
		plaintext, e = cipher.OpenMDMEscrow(bounded, scope, record.String(), sealed)
		if e != nil || len(plaintext) == 0 {
			recordRefused = bounded.Err() == nil && scope.Valid(bounded, m.factory.InstanceID())
			if e == nil {
				e = mdmcommand.ErrSecretUnavailable
			}
		}
		return e
	})
	if err != nil || len(plaintext) == 0 {
		clear(plaintext)
		if dekOpened && recordRefused {
			return nil, mdmcommand.ErrSecretUnavailable
		}
		return nil, errMaterialiseUnavailable
	}
	return plaintext, nil
}
