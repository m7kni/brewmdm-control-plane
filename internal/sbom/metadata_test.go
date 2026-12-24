package sbom

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"github.com/google/uuid"
	"testing"
	"time"
)

func TestMetadataAndCanonicalJSON(t *testing.T) {
	pub := append([]byte{4}, make([]byte, 64)...)
	fp := sha256.Sum256(pub)
	now := time.Unix(3, 4).UTC()
	m, err := NewVerifierMetadata(uuid.New(), uuid.New(), now, []EpochMetadata{{Epoch: 1, State: "active", ActivatedAt: now, PublicKey: base64.RawURLEncoding.EncodeToString(pub), KeyFingerprint: hex.EncodeToString(fp[:])}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	got, err := CanonicalJSON(map[string]any{"z": 1, "a": []any{true, "x"}})
	if err != nil || string(got) != "{\"a\":[true,\"x\"],\"z\":1}" {
		t.Fatalf("%s %v", got, err)
	}
}

func TestCanonicalJSONUsesJCSStringEscapingAndUTF16KeyOrder(t *testing.T) {
	got, err := CanonicalJSON(map[string]any{"\ue000": "<>&\u2028", "\U00010000": "\b\t\n\f\r\x01"})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"𐀀\":\"\\b\\t\\n\\f\\r\\u0001\",\"\":\"<>& \"}"
	if string(got) != want {
		t.Fatalf("canonical JSON = %q, want %q", got, want)
	}
}
