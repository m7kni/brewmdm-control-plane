package benchmark

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// storedFormats reads back the canonical bytes of every format an import has
// ever recorded, by the format they declare. A format's reader and its types
// are frozen: they share nothing with the encoder, so a new format adds a
// reader here and changes no earlier one, and every earlier import stays
// readable.
var storedFormats = map[string]func([]byte) (canonicalDocument, error){
	formatV1: readStoredV1,
}

// Stored reads a revision back from the canonical bytes an import recorded.
// The bytes must hash to the identity and be exactly their format's canonical
// encoding of the document they hold. It re-checks no consumer binding: an
// imported revision never changes, so one whose schema or posture policy has
// since moved on stays readable, and Report shows its results as unavailable.
func Stored(id string, canonical []byte) (Revision, error) {
	digest := sha256.Sum256(canonical)
	if id != "sha256:"+hex.EncodeToString(digest[:]) {
		return Revision{}, refuse(RefusedRevisionMismatch)
	}
	var header struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(canonical, &header) != nil {
		return Revision{}, refuse(RefusedCandidateEncoding)
	}
	read, known := storedFormats[header.Format]
	if !known {
		return Revision{}, refuse(RefusedCandidateEncoding)
	}
	document, err := read(canonical)
	if err != nil {
		return Revision{}, err
	}
	return Revision{id: id, canonical: bytes.Clone(canonical), document: document, rules: document.Rules}, nil
}
