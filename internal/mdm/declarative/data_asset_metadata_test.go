package declarative

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestDataAssetReferenceMetadata(t *testing.T) {
	t.Parallel()
	const kind = "com.apple.asset.data"
	const mediaType, body = "text/plain", "hello"
	derived, err := DeriveAssetReferencePayload([]byte(`{}`), "https://assets.example.test", uuid.MustParse("11111111-1111-4111-8111-111111111111"), kind, mediaType, []byte(body))
	if err != nil {
		t.Fatal(err)
	}

	// The pinned Apple assets/data.yaml allows explicit MDM, explicit None and
	// omitted Authentication (defaults to MDM). None here is only a non-secret
	// fixture for Apple's wire contract, not a BrewMDM public delivery path.
	const reference = `"Reference":{"DataURL":"https://assets.example.test/data.txt","ContentType":"text/plain","Size":5,"Hash-SHA-256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}`
	target := schema.Target{OS: "macOS", OSVersion: "27.2", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	for _, mode := range []struct {
		name, payload, declaredMode string
	}{
		{"explicit MDM", string(derived), "MDM"},
		{"explicit None", `{` + reference + `,"Authentication":{"Type":"None"}}`, "None"},
		{"default MDM", `{` + reference + `}`, ""},
	} {
		t.Run(mode.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal([]byte(mode.payload), &payload); err != nil {
				t.Fatal(err)
			}
			if err := schema.ValidateDeclarationPayload(kind, payload, target); err != nil {
				t.Fatalf("data asset metadata refused by pinned schema: %v", err)
			}
			auth, hasAuth := payload["Authentication"].(map[string]any)
			if hasAuth != (mode.declaredMode != "") || (hasAuth && auth["Type"] != mode.declaredMode) {
				t.Fatalf("unexpected Authentication for %s", mode.name)
			}
			ref, ok := payload["Reference"].(map[string]any)
			if !ok || ref["ContentType"] == nil || ref["Size"] == nil || ref["Hash-SHA-256"] == nil {
				t.Fatal("expected all three comparison fields in Reference")
			}
			for _, observation := range []struct {
				name, mediaType, body, mismatch string
			}{
				{"matches", mediaType, body, ""},
				{"media type differs", "application/octet-stream", body, "ContentType"},
				{"size differs", mediaType, "hell", "Size"},
				{"same size different bytes", mediaType, "hallo", "Hash-SHA-256"},
			} {
				t.Run(observation.name, func(t *testing.T) {
					if got := dataAssetMetadataMismatch(ref, observation.mediaType, observation.body); got != observation.mismatch {
						t.Errorf("first metadata mismatch = %q, want %q", got, observation.mismatch)
					}
				})
			}
		})
	}
}

// Compare a synthetic observation to the declaration without making a request.
func dataAssetMetadataMismatch(ref map[string]any, mediaType, body string) string {
	if ref["ContentType"] != mediaType {
		return "ContentType"
	}
	if ref["Size"] != float64(len(body)) {
		return "Size"
	}
	digest := sha256.Sum256([]byte(body))
	if ref["Hash-SHA-256"] != hex.EncodeToString(digest[:]) {
		return "Hash-SHA-256"
	}
	return ""
}
