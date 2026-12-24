package profiles

import (
	"bytes"
	"github.com/google/uuid"
	"github.com/micromdm/plist"
	"testing"
)

func fileVaultSourceFixture(t *testing.T, document, key uuid.UUID, location string, certificate []byte) []byte {
	t.Helper()
	cert := uuid.NewSHA1(document, []byte("filevault.escrow-certificate:"+key.String())).String()
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.filevault", "PayloadUUID": uuid.NewSHA1(document, []byte("profile")).String(), "PayloadDisplayName": "FileVault", "PayloadContent": []any{
		map[string]any{"PayloadType": "com.apple.security.pkcs1", "PayloadVersion": 1, "PayloadIdentifier": "com.example.filevault.certificate", "PayloadUUID": cert, "PayloadCertificateFileName": "escrow.cer", "PayloadContent": certificate},
		map[string]any{"PayloadType": "com.apple.security.FDERecoveryKeyEscrow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.filevault.escrow", "PayloadUUID": uuid.NewSHA1(document, []byte("filevault.escrow")).String(), "EncryptCertPayloadUUID": cert, "Location": location},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFileVaultMaterializedIdentitySeparatesDocumentsAndContent(t *testing.T) {
	enrolment, document, key := uuid.New(), uuid.New(), uuid.New()
	source := fileVaultSourceFixture(t, document, key, "IT", []byte{0, 1, 2, 255})
	first, firstUUID, err := CompileFileVault(enrolment, document, key, source)
	if err != nil {
		t.Fatal(err)
	}
	repeat, repeatUUID, err := CompileFileVault(enrolment, document, key, source)
	if err != nil || firstUUID != repeatUUID || !bytes.Equal(first, repeat) {
		t.Fatalf("identical content not deterministic: %v", err)
	}
	if firstUUID.String() == uuid.NewSHA1(document, []byte("profile")).String() {
		t.Fatal("delivered identity still equals stable document identity")
	}
	for _, scenario := range []struct {
		name                     string
		enrolment, document, key uuid.UUID
		source                   []byte
	}{
		{"location", enrolment, document, key, fileVaultSourceFixture(t, document, key, "Desk", []byte{0, 1, 2, 255})},
		{"certificate", enrolment, document, key, fileVaultSourceFixture(t, document, key, "IT", []byte{0, 1, 3, 255})},
		{"enrolment", uuid.New(), document, key, source},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			_, actual, err := CompileFileVault(scenario.enrolment, scenario.document, scenario.key, scenario.source)
			if err != nil || actual == firstUUID {
				t.Fatalf("content/scope change reused identity: %v", err)
			}
		})
	}
	other := uuid.New()
	_, otherUUID, err := CompileFileVault(enrolment, other, key, fileVaultSourceFixture(t, other, key, "IT", []byte{0, 1, 2, 255}))
	if err != nil || otherUUID == firstUUID {
		t.Fatalf("different document shares identity: %v", err)
	}
	before, _ := parseProfilePlist(source)
	after, _ := parseProfilePlist(first)
	for i := range before.payloads {
		a, _ := canonicalFileVaultPlist(before.payloads[i].value)
		b, _ := canonicalFileVaultPlist(after.payloads[i].value)
		if !bytes.Equal(a, b) {
			t.Fatal("nested payload identity/content changed")
		}
	}
	if _, _, err := CompileFileVault(enrolment, uuid.New(), key, source); err == nil {
		t.Fatal("foreign document source accepted")
	}
	if _, _, err := CompileFileVault(enrolment, document, uuid.New(), source); err == nil {
		t.Fatal("foreign certificate binding accepted")
	}
}
