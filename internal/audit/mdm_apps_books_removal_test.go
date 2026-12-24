package audit

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAppsBooksRemovalQueuedNamesNoPerson(t *testing.T) {
	t.Parallel()
	fact := MDMAppsBooksRemoval{Enrolment: uuid.New(), Install: uuid.New(), CommandUUID: uuid.New(), Group: uuid.New(), Assignment: uuid.New(), AssignedBy: uuid.New(), AdamID: "123456", At: time.Unix(1785753950, 0).UTC()}
	entry, err := NewMDMAppsBooksRemovalQueued(Server(), fact)
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	want := `{"schemaVersion":2,"installId":"` + fact.Install.String() + `","commandUuid":"` + fact.CommandUUID.String() + `","adamId":"123456","reason":"unassigned","groupId":"` + fact.Group.String() + `","assignmentId":"` + fact.Assignment.String() + `","assignedByUserId":"` + fact.AssignedBy.String() + `"}`
	if err != nil || record.eventType != "mdm.apps-books.removal-queued" || record.actor.Valid || record.actorDevice.Valid ||
		record.subject.Bytes != fact.Enrolment || !record.occurredAt.Equal(fact.At) || string(record.data) != want {
		t.Fatalf("record = %#v data %s, %v", record, record.data, err)
	}
	for name, change := range map[string]func(*MDMAppsBooksRemoval){
		"no enrolment":      func(f *MDMAppsBooksRemoval) { f.Enrolment = uuid.Nil },
		"no install":        func(f *MDMAppsBooksRemoval) { f.Install = uuid.Nil },
		"no command":        func(f *MDMAppsBooksRemoval) { f.CommandUUID = uuid.Nil },
		"no group":          func(f *MDMAppsBooksRemoval) { f.Group = uuid.Nil },
		"no assignment":     func(f *MDMAppsBooksRemoval) { f.Assignment = uuid.Nil },
		"no author":         func(f *MDMAppsBooksRemoval) { f.AssignedBy = uuid.Nil },
		"no time":           func(f *MDMAppsBooksRemoval) { f.At = time.Time{} },
		"no item":           func(f *MDMAppsBooksRemoval) { f.AdamID = "" },
		"leading zero":      func(f *MDMAppsBooksRemoval) { f.AdamID = "0123" },
		"not a number":      func(f *MDMAppsBooksRemoval) { f.AdamID = "12a4" },
		"more than 19 long": func(f *MDMAppsBooksRemoval) { f.AdamID = "12345678901234567890" },
	} {
		refused := fact
		change(&refused)
		if entry, err := NewMDMAppsBooksRemovalQueued(Server(), refused); err == nil {
			t.Errorf("%s: accepted %#v", name, entry)
		}
	}
	if entry, err := NewMDMAppsBooksRemovalQueued(nil, fact); err == nil {
		t.Errorf("accepted an event without the server actor: %#v", entry)
	}
}

// The audit viewer lists only the known names, so an app removal recorded under
// any other name would be stored and never shown.
func TestAppRemovalEventsAreInTheAuditViewerVocabulary(t *testing.T) {
	t.Parallel()
	for _, name := range []FoundationEventName{MDMAppsBooksRemovalQueued, MDMRemoteOperationRequested} {
		if !slices.Contains(KnownFoundationEventNames(), string(name)) {
			t.Errorf("%s is not in KnownFoundationEventNames", name)
		}
	}
}
