package email

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
)

// An existing recipient bucket must remain addressable when the same fixture
// key moves from delivery custody to mail quota custody. Compute the expected
// digest outside the implementation so a shared derivation change cannot
// silently reset both arms of a migration test.
func TestExistingRecipientQuotaBucketKeySurvivesCustodyRename(t *testing.T) {
	t.Parallel()
	root := bytes.Repeat([]byte{0x6a}, sha256.Size)
	instance := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	key, err := DeriveRecipientQuotaKey(root, instance[:])
	if err != nil {
		t.Fatal(err)
	}
	digest, err := RecipientQuotaDigest(key, "recipient@example.test")
	if err != nil {
		t.Fatal(err)
	}
	const legacyBucket = "ab918dedd95fffa517b3fd81e8559ddad0923e763600b8414d68e1a36a337689"
	if hex.EncodeToString(digest) != legacyBucket {
		t.Fatal("mail quota derivation no longer addresses the existing recipient bucket")
	}
}

func TestRecipientQuotaKeyIsAccountBoundAndPurposeSeparated(t *testing.T) {
	t.Parallel()
	root := bytes.Repeat([]byte{0x6a}, sha256.Size)
	first, err := DeriveRecipientQuotaKey(root, []byte("first-account"))
	if err != nil {
		t.Fatalf("DeriveRecipientQuotaKey(first) error = %v", err)
	}
	second, err := DeriveRecipientQuotaKey(root, []byte("second-account"))
	if err != nil {
		t.Fatalf("DeriveRecipientQuotaKey(second) error = %v", err)
	}
	if len(first) != sha256.Size || bytes.Equal(first, root) || bytes.Equal(first, second) {
		t.Fatal("recipient quota key derivation lost width, purpose separation, or account binding")
	}
	if _, err := DeriveRecipientQuotaKey(root[:len(root)-1], []byte("first-account")); err == nil {
		t.Fatal("DeriveRecipientQuotaKey() accepted malformed root material")
	}
}
