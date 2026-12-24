package crypto

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
)

// InstanceDEKManager is the request-path custody boundary for one BrewMDM
// instance. PostgreSQL retains only the wrapped DEK; exact-version deployment
// keys remain behind KeyCustody and plaintext DEK copies are cleared after use.
type InstanceDEKManager struct {
	instanceID string
	instance   InstanceIdentity
	record     RecordIdentity
	store      *EnvelopeStore
	custody    KeyCustody
	random     io.Reader
}

func NewInstanceDEKManager(instanceID string, store *EnvelopeStore, custody KeyCustody, random io.Reader) (*InstanceDEKManager, error) {
	instance, instanceErr := ParseInstanceIdentity(instanceID)
	record, recordErr := ParseRecordIdentity(instanceID)
	if instanceErr != nil || recordErr != nil || store == nil || custody == nil || random == nil {
		return nil, ErrEnvelopeUnavailable
	}
	return &InstanceDEKManager{instanceID: instanceID, instance: instance, record: record, store: store, custody: custody, random: random}, nil
}

// Ready ensures ciphertext custody exists and verifies that it opens under the
// exact wrapping-key version persisted with the envelope.
func (manager *InstanceDEKManager) Ready(ctx context.Context) error {
	_, dek, err := manager.openCurrent(ctx)
	clear(dek)
	return err
}

// Prepare is the process-start lifecycle for instance DEK custody. It creates
// the initial envelope when absent, proves the persisted version can be
// opened from exact-version custody, monotonically rewraps it to the current
// deployment key, and independently verifies the committed result. Callers
// must retain old and current wrapping keys in custody until this succeeds.
func (manager *InstanceDEKManager) Prepare(ctx context.Context) error {
	_, err := manager.PrepareWhen(ctx, nil)
	return err
}

// RewrapGate decides, inside the rewrap transaction and under the envelope
// row lock, whether the envelope may move from the stored wrapping-key
// version to the target. With more than one node it answers false while any
// live node cannot open the target version: that node reads the envelope on
// every request and would be locked out the moment the rewrap commits.
type RewrapGate func(ctx context.Context, tx pgx.Tx, stored, target uint32) (bool, error)

// PrepareWhen is Prepare with the rewrap held behind gate. It reports whether
// the envelope is at the current wrapping-key version when it returns. A held
// rewrap is not a fault: the envelope stays as stored, this node keeps
// opening it with the stored version's key, and a later RewrapWhen moves it.
// A nil gate always allows the rewrap, which is Prepare.
func (manager *InstanceDEKManager) PrepareWhen(ctx context.Context, gate RewrapGate) (bool, error) {
	if err := manager.Ready(ctx); err != nil {
		return false, fmt.Errorf("prepare instance DEK custody: %w", err)
	}
	converged, err := manager.RewrapWhen(ctx, gate)
	if err != nil {
		return false, fmt.Errorf("converge instance DEK wrapping key: %w", err)
	}
	if err := manager.Ready(ctx); err != nil {
		return false, fmt.Errorf("verify prepared instance DEK custody: %w", err)
	}
	return converged, nil
}

// EmailBlindIndex derives the only supported email lookup index from the
// persisted instance DEK. The deployment wrapping key is never used directly
// as an application-data key.
func (manager *InstanceDEKManager) EmailBlindIndex(ctx context.Context, canonicalEmail []byte) ([32]byte, error) {
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(dek)
	return EmailBlindIndex(dek, canonicalEmail)
}

// SealEmailIdentity encrypts one canonical email for its immutable database
// record identity. Callers persist only the returned ciphertext components.
func (manager *InstanceDEKManager) SealEmailIdentity(ctx context.Context, recordID string, plaintext []byte) (SealedEmailIdentity, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedEmailIdentity{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedEmailIdentity{}, err
	}
	defer clear(dek)
	return sealEmailIdentity(manager.random, dek, manager.instance, record, plaintext)
}

// OpenEmailIdentity authenticates the instance, immutable record, fixed
// purpose, and fixed DEK generation before returning a short-lived plaintext.
func (manager *InstanceDEKManager) OpenEmailIdentity(ctx context.Context, recordID string, sealed SealedEmailIdentity) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openEmailIdentity(dek, manager.instance, record, sealed)
}

// SealEndpointSecret encrypts one endpoint-secret revision without exposing
// the instance DEK outside the crypto custody boundary.
func (manager *InstanceDEKManager) SealEndpointSecret(ctx context.Context, revisionID string, plaintext []byte) (SealedEndpointSecret, error) {
	record, err := ParseRecordIdentity(revisionID)
	if err != nil {
		return SealedEndpointSecret{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedEndpointSecret{}, err
	}
	defer clear(dek)
	return sealEndpointSecret(manager.random, dek, manager.instance, record, plaintext)
}

// OpenEndpointSecret authenticates the instance, revision, fixed purpose,
// and fixed DEK generation before returning short-lived plaintext.
func (manager *InstanceDEKManager) OpenEndpointSecret(ctx context.Context, revisionID string, sealed SealedEndpointSecret) ([]byte, error) {
	record, err := ParseRecordIdentity(revisionID)
	if err != nil {
		return nil, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openEndpointSecret(dek, manager.instance, record, sealed)
}

// SealMDMPushCredential encrypts one immutable push custody record without
// exposing the instance DEK outside this custody boundary.
func (manager *InstanceDEKManager) SealMDMPushCredential(ctx context.Context, recordID string, plaintext []byte) (SealedMDMPushCredential, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedMDMPushCredential{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedMDMPushCredential{}, err
	}
	defer clear(dek)
	return sealMDMPushCredential(manager.random, dek, manager.instance, record, plaintext)
}

// OpenMDMPushCredential authenticates the instance, immutable record and
// push custody purpose before returning a short lived plaintext copy.
func (manager *InstanceDEKManager) OpenMDMPushCredential(ctx context.Context, recordID string, sealed SealedMDMPushCredential) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMPushCredential(dek, manager.instance, record, sealed)
}

// SealMDMFileVaultEscrowKey seals one PKCS#8 private key under its epoch row id.
func (manager *InstanceDEKManager) SealMDMFileVaultEscrowKey(ctx context.Context, recordID string, plaintext []byte) (SealedFileVaultSecret, error) {
	return manager.sealFileVault(ctx, recordID, MDMFileVaultEscrowKeyCiphertextV1, plaintext)
}
func (manager *InstanceDEKManager) OpenMDMFileVaultEscrowKey(ctx context.Context, recordID string, sealed SealedFileVaultSecret) ([]byte, error) {
	return manager.openFileVault(ctx, recordID, MDMFileVaultEscrowKeyCiphertextV1, sealed)
}

// SealMDMFileVaultPRK binds the device and generation inside the authenticated plaintext.
func (manager *InstanceDEKManager) SealMDMFileVaultPRK(ctx context.Context, recordID, deviceID string, generation int64, prk []byte) (SealedFileVaultSecret, error) {
	binding, err := fileVaultPRKBinding(deviceID, generation, prk)
	if err != nil {
		return SealedFileVaultSecret{}, err
	}
	defer clear(binding)
	return manager.sealFileVault(ctx, recordID, MDMFileVaultPRKCiphertextV1, binding)
}
func (manager *InstanceDEKManager) OpenMDMFileVaultPRK(ctx context.Context, recordID, deviceID string, generation int64, sealed SealedFileVaultSecret) ([]byte, error) {
	binding, err := manager.openFileVault(ctx, recordID, MDMFileVaultPRKCiphertextV1, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(binding)
	return parseFileVaultPRKBinding(deviceID, generation, binding)
}

func (manager *InstanceDEKManager) sealFileVault(ctx context.Context, recordID string, purpose AADPurpose, plaintext []byte) (SealedFileVaultSecret, error) {
	if manager == nil {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedFileVaultSecret{}, ErrEnvelopeUnavailable
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedFileVaultSecret{}, err
	}
	defer clear(dek)
	return sealFileVault(manager.random, dek, manager.instance, record, purpose, plaintext)
}
func (manager *InstanceDEKManager) openFileVault(ctx context.Context, recordID string, purpose AADPurpose, sealed SealedFileVaultSecret) ([]byte, error) {
	if manager == nil {
		return nil, ErrEnvelopeUnavailable
	}
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openFileVault(dek, manager.instance, record, purpose, sealed)
}

// OpenEmailIdentityForLookup authenticates the exact active identity selected
// by a blind-index lookup under the caller's transaction. It re-derives the
// index from the opened plaintext and the same DEK before returning a
// short-lived canonical email copy, so ciphertext and lookup columns cannot
// be substituted independently.
func (manager *InstanceDEKManager) OpenEmailIdentityForLookup(ctx context.Context, tx pgx.Tx, recordID, userID string, blindIndexVersion uint16, blindIndex [32]byte) ([]byte, error) {
	if manager == nil || tx == nil || blindIndexVersion != 1 {
		return nil, ErrEnvelopeUnavailable
	}
	record, recordErr := ParseRecordIdentity(recordID)
	parsedRecordID, recordUUIDErr := canonicalid.Read(recordID)
	parsedUserID, userUUIDErr := canonicalid.Read(userID)
	if recordErr != nil || recordUUIDErr != nil || userUUIDErr != nil {
		return nil, ErrEnvelopeUnavailable
	}
	row, err := cryptodb.New(tx).GetActiveEmailIdentityCiphertextForLookup(ctx, cryptodb.GetActiveEmailIdentityCiphertextForLookupParams{
		EmailIdentityID:   pgtype.UUID{Bytes: parsedRecordID, Valid: true},
		UserID:            pgtype.UUID{Bytes: parsedUserID, Valid: true},
		BlindIndexVersion: 1,
		BlindIndex:        blindIndex[:],
	})
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(row.Nonce)
	defer clear(row.Ciphertext)
	defer clear(row.Tag)
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	plaintext, err := openEmailIdentity(dek, manager.instance, record, SealedEmailIdentity{Nonce: row.Nonce, Ciphertext: row.Ciphertext, Tag: row.Tag})
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	derivedIndex, err := EmailBlindIndex(dek, plaintext)
	if err != nil || subtle.ConstantTimeCompare(derivedIndex[:], blindIndex[:]) != 1 {
		clear(derivedIndex[:])
		clear(plaintext)
		return nil, ErrEnvelopeUnavailable
	}
	clear(derivedIndex[:])
	return plaintext, nil
}

// Rewrap moves the persisted envelope to the current deployment wrapping-key
// version without changing the DEK. Key-provider and cryptographic work is
// staged before the PostgreSQL row lock; the lock is held only for an exact
// read-back and compare-and-swap commit. A concurrent winner is retried as an
// idempotent success after its ciphertext authenticates under the target key.
func (manager *InstanceDEKManager) Rewrap(ctx context.Context) error {
	_, err := manager.RewrapWhen(ctx, nil)
	return err
}

// RewrapWhen is Rewrap held behind gate. It reports whether the envelope is
// at the current wrapping-key version when it returns: false means the gate
// held the rewrap and the envelope is unchanged. The gate is not asked when
// the envelope is already current. A nil gate always allows the rewrap.
func (manager *InstanceDEKManager) RewrapWhen(ctx context.Context, gate RewrapGate) (bool, error) {
	if manager == nil || manager.store == nil || manager.custody == nil || manager.random == nil {
		return false, ErrEnvelopeUnavailable
	}
	target, err := manager.custody.CurrentWrappingKey()
	if err != nil {
		return false, fmt.Errorf("load current wrapping key: %w", err)
	}
	if err := ValidateWrappingKey(target); err != nil {
		return false, err
	}
	target.Material = append([]byte(nil), target.Material...)
	defer clear(target.Material)

	for {
		stored, err := manager.store.Read(ctx)
		if err != nil || stored.InstanceID != manager.instanceID {
			return false, ErrEnvelopeUnavailable
		}
		if stored.Envelope.WrappingKeyVersion > target.Version {
			return false, ErrEnvelopeDowngrade
		}
		if stored.Envelope.WrappingKeyVersion == target.Version {
			dek, err := OpenDEK(target.Material, manager.instance, manager.record, stored.Envelope)
			clear(dek)
			if err != nil {
				return false, fmt.Errorf("verify current instance DEK: %w", err)
			}
			return true, nil
		}
		old, err := RequireWrappingKey(manager.custody, stored.Envelope.WrappingKeyVersion)
		if err != nil {
			return false, err
		}
		dek, err := OpenDEK(old.Material, manager.instance, manager.record, stored.Envelope)
		clear(old.Material)
		if err != nil {
			return false, fmt.Errorf("open instance DEK for rewrap: %w", err)
		}
		replacement, err := SealDEK(manager.random, target.Material, manager.instance, manager.record, stored.Envelope.DEKGeneration(), target.Version, dek)
		clear(dek)
		if err != nil {
			return false, fmt.Errorf("seal instance DEK for rewrap: %w", err)
		}
		err = manager.store.WithTx(ctx, func(tx pgx.Tx) error {
			locked, err := manager.store.ReadForRewrap(ctx, tx)
			if err != nil {
				return err
			}
			if !sameStoredEnvelope(locked, stored) {
				return ErrEnvelopeCAS
			}
			if gate != nil {
				allowed, err := gate(ctx, tx, stored.Envelope.WrappingKeyVersion, target.Version)
				if err != nil {
					return fmt.Errorf("decide instance DEK rewrap: %w", err)
				}
				if !allowed {
					return storepkg.ExpectedRollback(errRewrapHeld)
				}
			}
			return manager.store.CommitRewrap(ctx, tx, stored, replacement)
		})
		if errors.Is(err, errRewrapHeld) {
			return false, nil
		}
		if !errors.Is(err, ErrEnvelopeCAS) {
			return err == nil, err
		}
	}
}

var errRewrapHeld = errors.New("DEK envelope rewrap is held")

func sameStoredEnvelope(first, second StoredEnvelope) bool {
	return first.InstanceID == second.InstanceID && first.Revision == second.Revision &&
		first.Envelope.WrappingKeyVersion == second.Envelope.WrappingKeyVersion &&
		first.Envelope.AADVersion == second.Envelope.AADVersion &&
		first.Envelope.DEKGeneration() == second.Envelope.DEKGeneration() &&
		bytes.Equal(first.Envelope.Nonce, second.Envelope.Nonce) &&
		bytes.Equal(first.Envelope.Ciphertext, second.Envelope.Ciphertext) &&
		bytes.Equal(first.Envelope.Tag, second.Envelope.Tag)
}

func (manager *InstanceDEKManager) openCurrent(ctx context.Context) (StoredEnvelope, []byte, error) {
	if manager == nil || manager.store == nil || manager.custody == nil || manager.random == nil {
		return StoredEnvelope{}, nil, ErrEnvelopeUnavailable
	}
	stored, err := manager.store.Read(ctx)
	if errors.Is(err, ErrEnvelopeUnavailable) {
		if initializeErr := manager.initialize(ctx); initializeErr != nil && !errors.Is(initializeErr, ErrEnvelopeUnavailable) {
			return StoredEnvelope{}, nil, initializeErr
		}
		stored, err = manager.store.Read(ctx)
	}
	if err != nil || stored.InstanceID != manager.instanceID {
		return StoredEnvelope{}, nil, ErrEnvelopeUnavailable
	}
	key, err := RequireWrappingKey(manager.custody, stored.Envelope.WrappingKeyVersion)
	if err != nil {
		return StoredEnvelope{}, nil, fmt.Errorf("open instance DEK custody: %w", err)
	}
	defer clear(key.Material)
	dek, err := OpenDEK(key.Material, manager.instance, manager.record, stored.Envelope)
	if err != nil {
		return StoredEnvelope{}, nil, fmt.Errorf("open instance DEK: %w", err)
	}
	return stored, dek, nil
}

func (manager *InstanceDEKManager) initialize(ctx context.Context) error {
	key, err := manager.custody.CurrentWrappingKey()
	if err != nil {
		return fmt.Errorf("load current wrapping key: %w", err)
	}
	if err := ValidateWrappingKey(key); err != nil {
		return err
	}
	key.Material = append([]byte(nil), key.Material...)
	defer clear(key.Material)
	dek := make([]byte, KeyBytes)
	if _, err := io.ReadFull(manager.random, dek); err != nil {
		return fmt.Errorf("generate instance DEK: %w", err)
	}
	defer clear(dek)
	envelope, err := SealDEK(manager.random, key.Material, manager.instance, manager.record, InitialDEKGeneration, key.Version, dek)
	if err != nil {
		return err
	}
	return manager.store.Initialize(ctx, manager.instanceID, envelope)
}
