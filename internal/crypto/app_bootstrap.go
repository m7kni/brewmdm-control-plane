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

// AppBootstrapMACInTx authenticates the binding of one management app bootstrap
// under a key derived from the instance DEK for that purpose alone. The value a
// device is given is this MAC, so the server can build it again at each delivery
// while it stores only the value's digest.
func (manager *InstanceDEKManager) AppBootstrapMACInTx(ctx context.Context, tx pgx.Tx, binding []byte) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(binding) == 0 {
		return result, errors.New("app bootstrap binding is required")
	}
	dek, err := manager.openDEKInTx(ctx, tx)
	if err != nil {
		return result, err
	}
	defer clear(dek)
	derived := make([]byte, KeyBytes)
	defer clear(derived)
	if _, err := io.ReadFull(hkdf.New(sha256.New, dek, nil, []byte("brewmdm.app-bootstrap/v1")), derived); err != nil {
		return result, fmt.Errorf("derive app bootstrap key: %w", err)
	}
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(binding)
	copy(result[:], mac.Sum(nil))
	return result, nil
}
