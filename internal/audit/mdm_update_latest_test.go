package audit

import (
	"slices"
	"strings"
	"testing"
)

const updateLatestActor = "11111111-1111-4111-8111-111111111111"

func TestMDMUpdateLatestFactsAreClosedAndFreeOfText(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		new   func() (Entry, error)
		event FoundationEventName
		data  string
	}{
		{"intent set", func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, "laptop", 1, "17:00:00", "exclude", 3)
		}, MDMUpdateLatestIntentSet, `{"schemaVersion":1,"role":"laptop","delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","intentRevision":3}`},
		{"hold acknowledged", func() (Entry, error) {
			return NewMDMUpdateLatestHoldAcknowledgedEvent(updateLatestActor, "server", "27.0.1", "2026-10-08T03:00:00", "2026-10-18T03:00:00")
		}, MDMUpdateLatestHoldAcknowledged, `{"schemaVersion":1,"role":"server","version":"27.0.1","beforeDeadline":"2026-10-08T03:00:00","afterDeadline":"2026-10-18T03:00:00"}`},
		{"major withdrawn", func() (Entry, error) {
			return NewMDMUpdateLatestMajorWithdrawnEvent(updateLatestActor, "laptop", "27.0.1", []string{"22222222-2222-4222-8222-222222222222"}, 4)
		}, MDMUpdateLatestMajorWithdrawn, `{"schemaVersion":1,"role":"laptop","groupKey":"27.0.1","deviceIds":["22222222-2222-4222-8222-222222222222"],"resolutionRevision":4}`},
		{"major withdrawn, a four-part key", func() (Entry, error) {
			return NewMDMUpdateLatestMajorWithdrawnEvent(updateLatestActor, "laptop", "26.7.1.2", []string{"22222222-2222-4222-8222-222222222222"}, 4)
		}, MDMUpdateLatestMajorWithdrawn, `{"schemaVersion":1,"role":"laptop","groupKey":"26.7.1.2","deviceIds":["22222222-2222-4222-8222-222222222222"],"resolutionRevision":4}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			entry, err := test.new()
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil || record.eventType != string(test.event) || !record.actor.Valid || record.subject.Valid || record.actorDevice.Valid || string(record.data) != test.data {
				t.Fatalf("record = %#v err=%v", record, err)
			}
		})
	}
}

func TestMDMUpdateLatestFactsRefuseAnythingOutsideTheClosedVocabulary(t *testing.T) {
	t.Parallel()
	canary := "CANARY-SECRET-7f3a91"
	for name, build := range map[string]func() (Entry, error){
		"withdrawal device text": func() (Entry, error) {
			return NewMDMUpdateLatestMajorWithdrawnEvent(updateLatestActor, "laptop", "27.0.1", []string{canary}, 1)
		},
		"withdrawal no devices": func() (Entry, error) {
			return NewMDMUpdateLatestMajorWithdrawnEvent(updateLatestActor, "laptop", "27.0.1", nil, 1)
		},
		"withdrawal key": func() (Entry, error) {
			return NewMDMUpdateLatestMajorWithdrawnEvent(updateLatestActor, "laptop", canary, []string{"22222222-2222-4222-8222-222222222222"}, 1)
		},
		"withdrawal revision": func() (Entry, error) {
			return NewMDMUpdateLatestMajorWithdrawnEvent(updateLatestActor, "laptop", "27.0.1", []string{"22222222-2222-4222-8222-222222222222"}, 0)
		},
		"intent actor": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(canary, "laptop", 1, "17:00:00", "exclude", 1)
		},
		"intent role": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, canary, 1, "17:00:00", "exclude", 1)
		},
		"intent negative": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, "laptop", -1, "17:00:00", "exclude", 1)
		},
		"intent time": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, "laptop", 1, "25:00:00", "exclude", 1)
		},
		"intent text time": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, "laptop", 1, canary, "exclude", 1)
		},
		"intent major mode": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, "laptop", 1, "17:00:00", canary, 1)
		},
		"intent revision": func() (Entry, error) {
			return NewMDMUpdateLatestIntentSetEvent(updateLatestActor, "laptop", 1, "17:00:00", "exclude", 0)
		},
		"ack actor": func() (Entry, error) {
			return NewMDMUpdateLatestHoldAcknowledgedEvent("", "laptop", "27.0.1", "2026-10-08T03:00:00", "2026-10-18T03:00:00")
		},
		"ack role": func() (Entry, error) {
			return NewMDMUpdateLatestHoldAcknowledgedEvent(updateLatestActor, canary, "27.0.1", "2026-10-08T03:00:00", "2026-10-18T03:00:00")
		},
		"ack version": func() (Entry, error) {
			return NewMDMUpdateLatestHoldAcknowledgedEvent(updateLatestActor, "laptop", canary, "2026-10-08T03:00:00", "2026-10-18T03:00:00")
		},
		"ack before": func() (Entry, error) {
			return NewMDMUpdateLatestHoldAcknowledgedEvent(updateLatestActor, "laptop", "27.0.1", canary, "2026-10-18T03:00:00")
		},
		"ack after": func() (Entry, error) {
			return NewMDMUpdateLatestHoldAcknowledgedEvent(updateLatestActor, "laptop", "27.0.1", "2026-10-08T03:00:00", canary)
		},
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: constructor accepted the input", name)
		} else if strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: error echoes input: %v", name, err)
		}
	}
	// A hand-built entry bypassing the constructors is refused when recorded.
	for name, entry := range map[string]mdmUpdateLatestEntry{
		"unknown name": {name: "mdm.update-latest.canary", actor: [16]byte{1}, role: "laptop"},
		"no actor":     {name: MDMUpdateLatestIntentSet, role: "laptop", deadlineTime: "17:00:00", majorUpgrades: "exclude", intentRevision: 1},
		"bad role":     {name: MDMUpdateLatestIntentSet, actor: [16]byte{1}, role: canary, deadlineTime: "17:00:00", majorUpgrades: "exclude", intentRevision: 1},
		"bad version":  {name: MDMUpdateLatestHoldAcknowledged, actor: [16]byte{1}, role: "laptop", version: canary, before: "2026-10-08T03:00:00", after: "2026-10-18T03:00:00"},
	} {
		if _, err := postgresEvent(entry); err == nil {
			t.Errorf("%s: recorded", name)
		}
	}
}

func TestMDMUpdateLatestEventsAreInTheKnownVocabulary(t *testing.T) {
	t.Parallel()
	known := KnownFoundationEventNames()
	if !slices.IsSorted(known) {
		t.Fatal("known event names are not sorted")
	}
	for _, name := range []FoundationEventName{MDMUpdateLatestIntentSet, MDMUpdateLatestHoldAcknowledged, MDMUpdateLatestMajorWithdrawn} {
		if !slices.Contains(known, string(name)) {
			t.Errorf("%s is missing from the known vocabulary", name)
		}
	}
}
