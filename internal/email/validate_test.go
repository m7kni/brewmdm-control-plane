package email

import (
	"bytes"
	"testing"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

func TestRecipientQuotaDigestIsFixedWidthAndOpaque(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{'k'}, int(emaillimits.EmailV1SendAddressDigestBytes))
	first, err := RecipientQuotaDigest(key, "recipient@example.test")
	if err != nil {
		t.Fatalf("RecipientQuotaDigest() error = %v", err)
	}
	defer clearSecret(first)
	second, err := RecipientQuotaDigest(key, "recipient@example.test")
	if err != nil {
		t.Fatalf("RecipientQuotaDigest() second error = %v", err)
	}
	defer clearSecret(second)
	if len(first) != int(emaillimits.EmailV1SendAddressDigestBytes) || !bytes.Equal(first, second) || bytes.Contains(first, []byte("recipient")) {
		t.Fatalf("digest does not satisfy fixed opaque contract: %x", first)
	}
}
