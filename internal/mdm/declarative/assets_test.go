package declarative

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestBuildAssetVerifiesStoredTriple(t *testing.T) {
	t.Parallel()
	content := []byte("asset bytes")
	digest := sha256.Sum256(content)
	asset, err := buildAsset("application/octet-stream", content, int64(len(content)), digest[:])
	if err != nil {
		t.Fatalf("buildAsset() error = %v", err)
	}
	if asset.ContentType != "application/octet-stream" || asset.Length != int64(len(content)) || asset.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("buildAsset() = %#v, want verified stored triple", asset)
	}
	content[0] = 'X'
	if string(asset.Bytes) != "asset bytes" {
		t.Fatalf("asset bytes were not copied: %q", asset.Bytes)
	}
}

func TestBuildAssetRejectsCorruptStoredTriple(t *testing.T) {
	t.Parallel()
	content := []byte("asset bytes")
	digest := sha256.Sum256(content)
	for _, test := range []struct {
		name   string
		length int64
		digest []byte
	}{
		{name: "length", length: int64(len(content) - 1), digest: digest[:]},
		{name: "digest", length: int64(len(content)), digest: make([]byte, sha256.Size)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := buildAsset("application/octet-stream", content, test.length, test.digest); err == nil {
				t.Fatal("buildAsset() error = nil, want corrupt stored triple rejection")
			}
		})
	}
}
