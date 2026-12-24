package declarative

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func fixtureHostedAssetCipher(t *testing.T, h *testdb.Harness) *brewcrypto.HostedAssetCipher {
	t.Helper()
	var instanceID string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	instance, err := brewcrypto.ParseInstanceIdentity(instanceID)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x4d}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	return brewcrypto.NewHostedAssetCipher(keys, instance)
}

func assertStoredHostedAsset(t *testing.T, h *testdb.Harness, cipher *brewcrypto.HostedAssetCipher, identifier, contentType string, content []byte) {
	t.Helper()
	var id uuid.UUID
	var media string
	var packed, digest []byte
	var length int64
	var version int32
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT d.id,a.content_type,a.content,a.content_length,a.content_sha256,a.content_key_version
FROM mdm_declaration_assets a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE d.identifier=$1`, identifier).Scan(&id, &media, &packed, &length, &digest, &version); err != nil {
		t.Fatal(err)
	}
	packedDigest := sha256.Sum256(packed)
	clearDigest := sha256.Sum256(content)
	if media != contentType || bytes.Contains(packed, content) || length != int64(len(packed)) || !bytes.Equal(digest, packedDigest[:]) || bytes.Equal(digest, clearDigest[:]) {
		t.Fatal("ordinary storage does not hold only the sealed file and its stored triple")
	}
	opened, err := cipher.Open(id, media, version, packed)
	if err != nil || !bytes.Equal(opened, content) {
		t.Fatal("stored envelope does not authenticate the exact uploaded bytes")
	}
}
