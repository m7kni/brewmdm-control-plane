package deviceread

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Declaration server tokens are an unsalted SHA-256 over the declaration's
// type, identifier and payload text. A fleet.read reader who can see one can
// confirm guesses of payload values that are otherwise owner-only, so a token
// never leaves this package in any device read. Drift is classified here from
// the raw tokens and only the closed state word is returned.
//
// Device-reported status and inventory facts are retained verbatim in the
// database, so the read boundary masks them by JSON key name. Matching inside a
// value would miss a token that the device nests anywhere else.
var serverTokenFactKeys = map[string]struct{}{
	"server-token":       {},
	"asset-server-token": {},
	// Declaration manifests and inventory responses spell the key in the
	// protocol's capitalised form.
	"ServerToken": {},
}

var errServerTokenRedaction = errors.New("device fact is not a single JSON value")

// withoutServerTokens returns raw unchanged when no server-token key is
// present, so a fact that never carried one keeps its stored bytes.
func withoutServerTokens(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errServerTokenRedaction
	}
	if !dropServerTokenKeys(value) {
		return raw, nil
	}
	return json.Marshal(value)
}

func dropServerTokenKeys(value any) bool {
	changed := false
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if _, drop := serverTokenFactKeys[key]; drop {
				delete(typed, key)
				changed = true
				continue
			}
			if dropServerTokenKeys(child) {
				changed = true
			}
		}
	case []any:
		for _, child := range typed {
			if dropServerTokenKeys(child) {
				changed = true
			}
		}
	}
	return changed
}
