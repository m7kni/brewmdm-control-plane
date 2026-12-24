package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMDMLayerAuditBoundsVisibleCausesWithoutChangingFullDigest(t *testing.T) {
	causes := make([]map[string]any, 70)
	for i := range causes {
		causes[i] = map[string]any{"kind": "priority", "revision": i + 1}
	}
	raw, err := json.Marshal(causes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	entry, err := NewMDMProfileLayerComposed(uuid.New(), uuid.New(), 2, "imperative", causes, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		Causes    []map[string]any `json:"causes"`
		Truncated bool             `json:"causesTruncated"`
		Digest    string           `json:"causesDigest"`
	}
	if err := json.Unmarshal(record.data, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Causes) != 64 || !data.Truncated || data.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("audit summary count=%d truncated=%t digest=%s", len(data.Causes), data.Truncated, data.Digest)
	}
}
