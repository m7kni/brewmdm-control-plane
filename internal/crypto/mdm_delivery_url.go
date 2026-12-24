package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/hkdf"
)

// MDMDeliveryURLMAC authenticates the canonical binding of one signed MDM
// delivery URL under a key derived from the instance DEK for that purpose
// alone. The binding's framing and its expiry belong to the delivery URL
// contract (internal/mdm/deliveryurl).
func MDMDeliveryURLMAC(dek, binding []byte) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(dek) != KeyBytes || len(binding) == 0 {
		return result, errors.New("valid DEK and delivery URL binding are required")
	}
	derived := make([]byte, KeyBytes)
	defer clear(derived)
	if _, err := io.ReadFull(hkdf.New(sha256.New, dek, nil, []byte("brewmdm.mdm-delivery-url-mac/v1")), derived); err != nil {
		return result, fmt.Errorf("derive delivery URL key: %w", err)
	}
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(binding)
	copy(result[:], mac.Sum(nil))
	return result, nil
}

// MDMDeliveryURLMACInTx is MDMDeliveryURLMAC under the stored instance DEK, read
// on the caller's transaction only, as OpenMDMFileVaultPRKInTx reads it: it never
// takes a second connection, and never initialises or rewraps the envelope. A
// missing, mismatched, non-static or corrupt envelope is ErrEnvelopeUnavailable;
// any other error is a dependency fault on tx.
func (manager *InstanceDEKManager) MDMDeliveryURLMACInTx(ctx context.Context, tx pgx.Tx, binding []byte) ([sha256.Size]byte, error) {
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer clear(dek)
	return MDMDeliveryURLMAC(dek, binding)
}
