package mdm

import (
	"context"
	"errors"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

var ErrEscrowUnavailable = errors.New("MDM escrow custody is unavailable")

// EscrowCustody is implemented by the existing instance DEK manager. It
// keeps plaintext DEK material behind the established secret-store custody
// boundary while this package persists only ciphertext components.
type EscrowCustody interface {
	SealEndpointSecret(context.Context, string, []byte) (brewcrypto.SealedEndpointSecret, error)
	OpenEndpointSecret(context.Context, string, brewcrypto.SealedEndpointSecret) ([]byte, error)
}

// EscrowCiphertext maps exactly to mdm_device_escrow's encrypted columns.
// RecordID is a generated UUID for the escrow row, so the existing instance
// DEK manager can bind ciphertext to an immutable record identity.
type EscrowCiphertext struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

func SealEscrow(ctx context.Context, custody EscrowCustody, recordID string, plaintext []byte) (EscrowCiphertext, error) {
	if custody == nil || recordID == "" || len(plaintext) == 0 {
		return EscrowCiphertext{}, ErrEscrowUnavailable
	}
	sealed, err := custody.SealEndpointSecret(ctx, recordID, plaintext)
	if err != nil {
		return EscrowCiphertext{}, ErrEscrowUnavailable
	}
	return EscrowCiphertext{
		DEKGeneration: sealed.DEKGeneration,
		AADVersion:    sealed.AADVersion,
		Nonce:         append([]byte(nil), sealed.Nonce...),
		Ciphertext:    append([]byte(nil), sealed.Ciphertext...),
		Tag:           append([]byte(nil), sealed.Tag...),
	}, nil
}

func OpenEscrow(ctx context.Context, custody EscrowCustody, recordID string, sealed EscrowCiphertext) ([]byte, error) {
	if custody == nil || recordID == "" || sealed.DEKGeneration != 1 || sealed.AADVersion != 1 || len(sealed.Nonce) != 12 || len(sealed.Ciphertext) == 0 || len(sealed.Tag) != 16 {
		return nil, ErrEscrowUnavailable
	}
	plaintext, err := custody.OpenEndpointSecret(ctx, recordID, brewcrypto.SealedEndpointSecret{
		DEKGeneration: sealed.DEKGeneration,
		AADVersion:    sealed.AADVersion,
		Nonce:         sealed.Nonce,
		Ciphertext:    sealed.Ciphertext,
		Tag:           sealed.Tag,
	})
	if err != nil || len(plaintext) == 0 {
		clear(plaintext)
		return nil, ErrEscrowUnavailable
	}
	return plaintext, nil
}
