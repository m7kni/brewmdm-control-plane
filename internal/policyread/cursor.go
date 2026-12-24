package policyread

import (
	"encoding/base64"
	"encoding/json"
	"math"
)

type revisionCursor struct {
	Revision uint64 `json:"revision"`
}

func parseRevisionCursor(value string) (revisionCursor, error) {
	if value == "" {
		return revisionCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return revisionCursor{}, ErrInvalidInput
	}
	var cursor revisionCursor
	if json.Unmarshal(raw, &cursor) != nil || cursor.Revision == 0 || cursor.Revision > uint64(math.MaxInt64) || encodeRevisionCursor(cursor) != value {
		return revisionCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func encodeRevisionCursor(cursor revisionCursor) string {
	raw, _ := json.Marshal(struct {
		Revision uint64 `json:"revision"`
	}{Revision: cursor.Revision})
	return base64.RawURLEncoding.EncodeToString(raw)
}
