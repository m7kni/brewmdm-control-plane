package audit

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// The built-in CA facts carry only the actor and the issuing CA id, and are
// part of the admitted vocabulary.
func TestMDMServiceCAEventsAreValueFree(t *testing.T) {
	const actor = "11111111-1111-4111-8111-111111111111"
	const issuer = "22222222-2222-4222-8222-222222222222"
	for name, build := range map[FoundationEventName]func(string, string) (Entry, error){
		MDMServiceCAIssuingRequested: NewMDMServiceCAIssuingRequestedEvent,
		MDMServiceCAIssuingActivated: NewMDMServiceCAIssuingActivatedEvent,
	} {
		if !slices.Contains(KnownFoundationEventNames(), string(name)) {
			t.Fatalf("%s is not in the admitted vocabulary", name)
		}
		entry, err := build(actor, issuer)
		if err != nil {
			t.Fatal(err)
		}
		record, err := entry.(mdmServiceCAEntry).record()
		if err != nil || record.eventType != string(name) || !record.actor.Valid || !record.subject.Valid || record.subject.Bytes != [16]byte(uuid.MustParse(issuer)) {
			t.Fatalf("%s record = %+v, %v", name, record, err)
		}
		var data map[string]any
		if err := json.Unmarshal(record.data, &data); err != nil || len(data) != 2 || data["issuerId"] != issuer {
			t.Fatalf("%s data = %s", name, record.data)
		}
		if _, err := build(actor, "CANARY"); err == nil {
			t.Fatalf("%s accepted a non-UUID issuer", name)
		}
	}
}
