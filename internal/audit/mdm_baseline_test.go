package audit

import (
	"slices"
	"strings"
	"testing"
)

const baselineActor = "11111111-1111-4111-8111-111111111111"

func TestMDMBaselineFactsAreClosedAndValueFree(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		new   func() (Entry, error)
		event FoundationEventName
		data  string
	}{
		{"binding saved", func() (Entry, error) { return NewMDMBaselineBindingEvent(MDMBaselineBindingSaved, baselineActor, 7) }, MDMBaselineBindingSaved, `{"schemaVersion":1,"bindingRevision":7}`},
		{"binding read", func() (Entry, error) { return NewMDMBaselineBindingEvent(MDMBaselineBindingRead, baselineActor, 7) }, MDMBaselineBindingRead, `{"schemaVersion":1,"bindingRevision":7}`},
		{"export", func() (Entry, error) { return NewMDMBaselineExportEvent(baselineActor, "2026.10.1", "server", 4096) }, MDMBaselineExportServed, `{"schemaVersion":1,"revision":"2026.10.1","template":"server","responseBytes":4096}`},
		{"diff", func() (Entry, error) { return NewMDMBaselineDiffEvent(baselineActor, "2026.10.1", "2026.11.1", 88) }, MDMBaselineDiffServed, `{"schemaVersion":1,"from":"2026.10.1","to":"2026.11.1","responseBytes":88}`},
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

func TestMDMBaselineFactsRefuseAnythingOutsideTheClosedVocabulary(t *testing.T) {
	t.Parallel()
	canary := "CANARY-SECRET-7f3a91"
	for name, build := range map[string]func() (Entry, error){
		"binding bad actor":     func() (Entry, error) { return NewMDMBaselineBindingEvent(MDMBaselineBindingSaved, canary, 1) },
		"binding wrong event":   func() (Entry, error) { return NewMDMBaselineBindingEvent(MDMBaselineExportServed, baselineActor, 1) },
		"binding revision zero": func() (Entry, error) { return NewMDMBaselineBindingEvent(MDMBaselineBindingRead, baselineActor, 0) },
		"export label":          func() (Entry, error) { return NewMDMBaselineExportEvent(baselineActor, canary, "laptop", 1) },
		"export template":       func() (Entry, error) { return NewMDMBaselineExportEvent(baselineActor, "2026.10.1", canary, 1) },
		"export negative":       func() (Entry, error) { return NewMDMBaselineExportEvent(baselineActor, "2026.10.1", "laptop", -1) },
		"export oversize": func() (Entry, error) {
			return NewMDMBaselineExportEvent(baselineActor, "2026.10.1", "laptop", MDMBaselineMaxResponseBytes+1)
		},
		"diff from": func() (Entry, error) {
			return NewMDMBaselineDiffEvent(baselineActor, "/Users/canary-owner", "2026.10.1", 1)
		},
		"diff to":    func() (Entry, error) { return NewMDMBaselineDiffEvent(baselineActor, "2026.10.1", canary, 1) },
		"diff actor": func() (Entry, error) { return NewMDMBaselineDiffEvent("", "2026.10.1", "2026.11.1", 1) },
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: constructor accepted the input", name)
		} else if strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), "canary") {
			t.Errorf("%s: error echoes input: %v", name, err)
		}
	}
	// A hand-built entry bypassing the constructors is refused when recorded.
	for name, entry := range map[string]mdmBaselineEntry{
		"unknown name": {name: "mdm.baseline.canary", actor: [16]byte{1}},
		"no actor":     {name: MDMBaselineBindingSaved, bindingRevision: 1},
		"bad template": {name: MDMBaselineExportServed, actor: [16]byte{1}, revision: "2026.10.1", template: canary},
		"bad to label": {name: MDMBaselineDiffServed, actor: [16]byte{1}, revision: "2026.10.1", to: canary},
	} {
		if _, err := postgresEvent(entry); err == nil {
			t.Errorf("%s: recorded", name)
		}
	}
}

func TestMDMBaselineEventsAreInTheKnownVocabulary(t *testing.T) {
	t.Parallel()
	known := KnownFoundationEventNames()
	if !slices.IsSorted(known) {
		t.Fatal("known event names are not sorted")
	}
	for _, name := range []FoundationEventName{MDMBaselineBindingSaved, MDMBaselineBindingRead, MDMBaselineExportServed, MDMBaselineDiffServed} {
		if !slices.Contains(known, string(name)) {
			t.Errorf("%s is missing from the known vocabulary", name)
		}
	}
}
