// Package recoverylock holds Recovery Lock credential custody for Apple
// silicon Macs: an Owner sets, rotates, verifies, reveals or clears the
// recoveryOS password, the server generates and seals every password, and the
// connect queue builds SetRecoveryLock and VerifyRecoveryLock only at delivery
// from the sealed custody record. The durable command body is always the
// BREWMDM-SEALED placeholder (fragment 1044 and 1083 CHECKs), so no password
// is ever stored outside its sealed custody row.
package recoverylock

import (
	"context"
	"errors"
	"io"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
)

var errPasswordInvalid = errors.New("recovery lock password is invalid")

// passwordKind keeps Recovery Lock ciphertexts apart from every other escrow
// kind. Stored rows depend on the domain, so it must not change.
var passwordKind = escrowcustody.PasswordKind{Domain: "brewmdm.mdm-recovery-lock-password/v1:", Invalid: errPasswordInvalid}

// generatePassword returns a fresh password the caller must clear.
func generatePassword(random io.Reader) ([]byte, error) {
	return escrowcustody.GeneratePassword(random)
}

func sealPassword(ctx context.Context, custody mdmboundary.EscrowCustody, record uuid.UUID, password []byte) (mdmboundary.EscrowCiphertext, error) {
	return passwordKind.Seal(ctx, custody, record, password)
}

// openPassword returns a password copy the caller must clear.
func openPassword(ctx context.Context, custody mdmboundary.EscrowCustody, record uuid.UUID, sealed mdmboundary.EscrowCiphertext) ([]byte, error) {
	return passwordKind.Open(ctx, custody, record, sealed)
}
