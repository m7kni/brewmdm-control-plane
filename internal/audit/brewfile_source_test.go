package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

func TestBrewfileSourceRevisedAuditKeepsBrowserAttributionWithoutSource(t *testing.T) {
	actor, session, brewfile := uuid.NewString(), uuid.NewString(), uuid.NewString()
	digest := sha256.Sum256([]byte("brew \"git\"\n"))
	entry, err := NewBrewfileSourceRevised(actor, session, brewfile, 7, 8, digest)
	if err != nil {
		t.Fatal(err)
	}
	event, err := postgresEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(event.data, &data); err != nil {
		t.Fatal(err)
	}
	if len(data) != 4 || data["sessionId"] != session || data["previousRevision"] != float64(7) || data["configurationRevision"] != float64(8) || data["sourceDigest"] != hex.EncodeToString(digest[:]) || event.eventType != string(BrewfileSourceRevised) || uuid.UUID(event.actor.Bytes).String() != actor || uuid.UUID(event.subject.Bytes).String() != brewfile || event.actorDevice.Valid {
		t.Fatalf("incorrect browser revision audit: %s", event.data)
	}
	for _, revision := range []uint64{0, 7, 9, 1 << 53} {
		if _, err := NewBrewfileSourceRevised(actor, session, brewfile, 7, revision, digest); err == nil {
			t.Fatalf("accepted non-successor/unsafe revision %d", revision)
		}
	}
	if _, err := NewBrewfileSourceRevised(actor, uuid.Nil.String(), brewfile, 7, 8, digest); err == nil {
		t.Fatal("accepted absent browser session")
	}
	if _, err := NewBrewfileSourceRevised(actor, session, brewfile, ^uint64(0), 0, digest); err == nil {
		t.Fatal("accepted overflowing predecessor")
	}
	if _, err := postgresEvent(brewfileSourceRevisedEntry{}); err == nil {
		t.Fatal("accepted invalid private entry")
	}
}
