package declarative

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Asset is the verified stored triple returned for a declaration asset. It is
// intentionally transport-agnostic: DataURL authentication is not a concern
// of the DDM check-in engine.
type Asset struct {
	ContentType string
	Bytes       []byte
	Length      int64
	SHA256      string
}

func buildAsset(contentType string, content []byte, length int64, storedDigest []byte) (Asset, error) {
	if contentType == "" || length != int64(len(content)) || len(storedDigest) != sha256.Size {
		return Asset{}, fmt.Errorf("invalid stored declaration asset triple")
	}
	digest := sha256.Sum256(content)
	if !bytes.Equal(digest[:], storedDigest) {
		return Asset{}, fmt.Errorf("stored declaration asset digest mismatch")
	}
	return Asset{
		ContentType: contentType,
		Bytes:       append([]byte(nil), content...),
		Length:      length,
		SHA256:      hex.EncodeToString(digest[:]),
	}, nil
}
