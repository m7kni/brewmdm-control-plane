package email

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
)

const recipientQuotaKeyPurpose = "brewmdm.email-recipient-quota-key/v1"

// DeriveRecipientQuotaKey separates the address-quota authority from the
// delivery encryption authority even when both are rooted in the same
// deployment-managed key material.
func DeriveRecipientQuotaKey(deploymentKey, accountContext []byte) ([]byte, error) {
	if len(deploymentKey) != sha256.Size || len(accountContext) == 0 {
		return nil, ErrUnavailable
	}
	material, err := hkdf.Key(sha256.New, deploymentKey, accountContext, recipientQuotaKeyPurpose, sha256.Size)
	if err != nil || len(material) != sha256.Size {
		clearSecret(material)
		return nil, errors.New("email quota key is unavailable")
	}
	return material, nil
}
