package localadmin

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// recordingCustody returns the plaintext as the ciphertext, so a test can read
// exactly what would be encrypted and under which record id.
type recordingCustody struct{ record string }

func (c *recordingCustody) SealEndpointSecret(_ context.Context, record string, plaintext []byte) (brewcrypto.SealedEndpointSecret, error) {
	c.record = record
	return brewcrypto.SealedEndpointSecret{DEKGeneration: 1, AADVersion: 1, Nonce: make([]byte, 12), Ciphertext: bytes.Clone(plaintext), Tag: make([]byte, 16)}, nil
}

func (c *recordingCustody) OpenEndpointSecret(_ context.Context, record string, sealed brewcrypto.SealedEndpointSecret) ([]byte, error) {
	if record != c.record {
		return nil, errors.New("wrong record")
	}
	return bytes.Clone(sealed.Ciphertext), nil
}

// Stored rows depend on these exact bytes: a changed prefix or shape would
// make every password already in custody unreadable.
func TestSealedPasswordFormatIsStable(t *testing.T) {
	random := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
	generated, err := generatePassword(bytes.NewReader(random))
	if err != nil || string(generated) != "ABCD-EFGH-JKLM-NPQR-STUV" {
		t.Fatalf("generated shape changed: %v", err)
	}
	custody, record := &recordingCustody{}, uuid.New()
	sealed, err := sealPassword(t.Context(), custody, record, generated)
	if err != nil {
		t.Fatal(err)
	}
	if want := "brewmdm.mdm-ade-local-admin-password/v1:ABCD-EFGH-JKLM-NPQR-STUV"; string(sealed.Ciphertext) != want || custody.record != record.String() {
		t.Fatal("sealed plaintext or record binding changed")
	}
	opened, err := openPassword(t.Context(), custody, record, sealed)
	if err != nil || !bytes.Equal(opened, generated) {
		t.Fatalf("stored password did not open: %v", err)
	}
}

func TestSealedPasswordRefusesOtherKindsAndShapes(t *testing.T) {
	custody, record := &recordingCustody{}, uuid.New()
	if _, err := sealPassword(t.Context(), custody, record, []byte("not-generated")); !errors.Is(err, errPasswordInvalid) {
		t.Fatalf("wrong shape: %v", err)
	}
	if _, err := sealPassword(t.Context(), custody, uuid.Nil, []byte("ABCD-EFGH-JKLM-NPQR-STUV")); !errors.Is(err, errPasswordInvalid) {
		t.Fatalf("no record: %v", err)
	}
	if _, err := sealPassword(t.Context(), nil, record, []byte("ABCD-EFGH-JKLM-NPQR-STUV")); !errors.Is(err, errPasswordInvalid) {
		t.Fatalf("no custody: %v", err)
	}
	for label, stored := range map[string]string{
		"another kind": "brewmdm.mdm-another-kind/v1:ABCD-EFGH-JKLM-NPQR-STUV",
		"no domain":    "ABCD-EFGH-JKLM-NPQR-STUV",
		"wrong shape":  "brewmdm.mdm-ade-local-admin-password/v1:ABCD-EFGH-JKLM-NPQR-STU0",
	} {
		sealed, err := mdmboundary.SealEscrow(t.Context(), custody, record.String(), []byte(stored))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = openPassword(t.Context(), custody, record, sealed); !errors.Is(err, mdmboundary.ErrEscrowUnavailable) {
			t.Errorf("%s opened: %v", label, err)
		}
	}
}
