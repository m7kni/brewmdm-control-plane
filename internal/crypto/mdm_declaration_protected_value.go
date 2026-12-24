package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/hkdf"
)

// ErrProtectedValueInvalid is one stored value that does not open under its
// binding. Unlike ErrEnvelopeUnavailable, which is the custody's own fault,
// nothing short of a new value repairs it.
var ErrProtectedValueInvalid = errors.New("protected value does not authenticate")

// MDMDeclarationProtectedValueBinding is everything a protected declaration
// value is bound to: its own row, the declaration that owns it, and the relay
// position and header it is served under. It names no revision, so a value kept
// by a later revision still opens, and one moved anywhere else does not.
type MDMDeclarationProtectedValueBinding struct {
	ValueID       string
	DeclarationID string
	RelayIndex    int
	Header        string
}

// MDMDeclarationProtectedValue is one plaintext to seal under its binding.
type MDMDeclarationProtectedValue struct {
	Binding   MDMDeclarationProtectedValueBinding
	Plaintext []byte
}

// SealedMDMDeclarationProtectedValue is one sealed value and its binding.
type SealedMDMDeclarationProtectedValue struct {
	Binding MDMDeclarationProtectedValueBinding
	Sealed  SealedFileVaultSecret
}

// declarationProtectedValueAAD extends the fixed AAD with the declaration, the
// relay index and the header name (HTTP header names ignore case), each in the
// same length-prefixed frame. The purpose is used nowhere else, so the longer
// frame list cannot be read as another purpose's.
func declarationProtectedValueAAD(instance InstanceIdentity, binding MDMDeclarationProtectedValueBinding) ([]byte, error) {
	record, err := ParseRecordIdentity(binding.ValueID)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	declaration, err := ParseRecordIdentity(binding.DeclarationID)
	if err != nil || binding.RelayIndex < 0 || binding.RelayIndex > math.MaxInt32 || binding.Header == "" || len(binding.Header) > math.MaxInt32 {
		return nil, ErrEnvelopeUnavailable
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, MDMDeclarationProtectedValueCiphertextV1)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	// #nosec G115 -- the range check above makes this conversion exact.
	index := binary.BigEndian.AppendUint32(nil, uint32(binding.RelayIndex))
	for _, frame := range [][]byte{declaration.bytes[:], index, []byte(strings.ToLower(binding.Header))} {
		// #nosec G115 -- the length check above makes this conversion exact.
		aad = binary.BigEndian.AppendUint32(aad, uint32(len(frame)))
		aad = append(aad, frame...)
	}
	return aad, nil
}

// SealMDMDeclarationProtectedValuesInTx seals the values of one declaration
// save on the caller's transaction only, reading the envelope once. It has the
// limits of OpenMDMFileVaultPRKInTx: no second connection, no initialisation or
// rewrap of the envelope and no remote key resolver.
func (manager *InstanceDEKManager) SealMDMDeclarationProtectedValuesInTx(ctx context.Context, tx pgx.Tx, values []MDMDeclarationProtectedValue) ([]SealedFileVaultSecret, error) {
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	sealed := make([]SealedFileVaultSecret, 0, len(values))
	for _, value := range values {
		aad, err := declarationProtectedValueAAD(manager.instance, value.Binding)
		if err != nil || manager.random == nil || len(value.Plaintext) == 0 {
			return nil, ErrEnvelopeUnavailable
		}
		one, err := sealSecretUnderAAD(manager.random, dek, aad, value.Plaintext)
		if err != nil {
			return nil, err
		}
		sealed = append(sealed, one)
	}
	return sealed, nil
}

// OpenMDMDeclarationProtectedValuesInTx opens every protected value of one
// served payload, or none, under the same limits. A value that does not
// authenticate under its binding is ErrProtectedValueInvalid, an unusable
// envelope is ErrEnvelopeUnavailable, and any other error is a dependency fault
// on tx. The caller clears the returned plaintexts.
func (manager *InstanceDEKManager) OpenMDMDeclarationProtectedValuesInTx(ctx context.Context, tx pgx.Tx, values []SealedMDMDeclarationProtectedValue) ([][]byte, error) {
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	opened := make([][]byte, 0, len(values))
	for _, value := range values {
		plain, err := openDeclarationProtectedValue(dek, manager.instance, value)
		if err != nil {
			for _, earlier := range opened {
				clear(earlier)
			}
			return nil, err
		}
		opened = append(opened, plain)
	}
	return opened, nil
}

// MDMRelaySaveReceiptInTx authenticates one protected relay save for exact
// replay. The replay identifier is a binding, never key material. No key
// leaves custody, and only the caller's transaction reads the envelope.
func (manager *InstanceDEKManager) MDMRelaySaveReceiptInTx(ctx context.Context, tx pgx.Tx, receiptID, request [sha256.Size]byte, decisions []byte) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(decisions) == 0 {
		return result, ErrEnvelopeUnavailable
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return result, err
	}
	defer clear(dek)
	var derived [KeyBytes]byte
	defer clear(derived[:])
	if _, err := io.ReadFull(hkdf.New(sha256.New, dek, nil, []byte("brewmdm.mdm-relay-save-receipt/v1")), derived[:]); err != nil {
		return result, ErrEnvelopeUnavailable
	}
	mac := hmac.New(sha256.New, derived[:])
	// The first three frames have fixed widths. The final frame is the
	// complete decision sequence, including its own boundaries and order.
	_, _ = mac.Write(manager.instance.bytes[:])
	_, _ = mac.Write(receiptID[:])
	_, _ = mac.Write(request[:])
	_, _ = mac.Write(decisions)
	copy(result[:], mac.Sum(nil))
	return result, nil
}

func openDeclarationProtectedValue(dek []byte, instance InstanceIdentity, value SealedMDMDeclarationProtectedValue) ([]byte, error) {
	sealed := value.Sealed
	aad, err := declarationProtectedValueAAD(instance, value.Binding)
	if err != nil || len(dek) != KeyBytes || sealed.DEKGeneration != uint32(InitialDEKGeneration) || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != tagBytes {
		return nil, ErrProtectedValueInvalid
	}
	plain, err := openSecretUnderAAD(dek, aad, sealed)
	if err != nil {
		return nil, ErrProtectedValueInvalid
	}
	return plain, nil
}
