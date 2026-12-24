package audit

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	postureActor     = "11111111-1111-4111-8111-111111111111"
	postureEnrolment = "22222222-2222-4222-8222-222222222222"
	postureException = "33333333-3333-4333-8333-333333333333"
)

func TestPostureExceptionFactsAreClosedAndFreeOfText(t *testing.T) {
	t.Parallel()
	expires := time.Date(2026, 12, 1, 9, 30, 15, 999, time.FixedZone("x", 3600))
	tests := []struct {
		name  string
		new   func() (Entry, error)
		event FoundationEventName
		data  string
	}{
		{"granted", func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(postureActor, postureEnrolment, postureException, "macos", "storage-encryption", expires)
		}, PostureExceptionGranted, `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"storage-encryption","expiresAt":"2026-12-01T08:30:15Z"}`},
		{"revoked", func() (Entry, error) {
			return NewPostureExceptionRevokedEvent(postureActor, postureEnrolment, postureException, "macos", "firewall")
		}, PostureExceptionRevoked, `{"schemaVersion":1,"exceptionId":"33333333-3333-4333-8333-333333333333","policyId":"macos","ruleId":"firewall"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			entry, err := test.new()
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil || record.eventType != string(test.event) || !record.actor.Valid || !record.subject.Valid || record.actorDevice.Valid || string(record.data) != test.data {
				t.Fatalf("record = %#v data=%s err=%v", record, record.data, err)
			}
			if record.subject.String() != postureEnrolment {
				t.Fatalf("subject = %s", record.subject.String())
			}
		})
	}
}

func TestPostureExceptionFactsRefuseAnythingOutsideTheClosedVocabulary(t *testing.T) {
	t.Parallel()
	canary := "CANARY-SECRET-7f3a91"
	expires := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for name, build := range map[string]func() (Entry, error){
		"actor": func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(canary, postureEnrolment, postureException, "macos", "firewall", expires)
		},
		"enrolment": func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(postureActor, canary, postureException, "macos", "firewall", expires)
		},
		"exception": func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(postureActor, postureEnrolment, canary, "macos", "firewall", expires)
		},
		"policy": func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(postureActor, postureEnrolment, postureException, canary, "firewall", expires)
		},
		"rule": func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(postureActor, postureEnrolment, postureException, "macos", canary, expires)
		},
		"no expiry": func() (Entry, error) {
			return NewPostureExceptionGrantedEvent(postureActor, postureEnrolment, postureException, "macos", "firewall", time.Time{})
		},
		"revoke rule": func() (Entry, error) {
			return NewPostureExceptionRevokedEvent(postureActor, postureEnrolment, postureException, "macos", "Firewall rule")
		},
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: constructor accepted the input", name)
		} else if strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: error echoes input: %v", name, err)
		}
	}
	for name, entry := range map[string]postureExceptionEntry{
		"unknown name": {name: "posture.exception.canary", actor: [16]byte{1}, enrolment: [16]byte{2}, exception: [16]byte{3}, policyID: "macos", ruleID: "firewall"},
		"no actor":     {name: PostureExceptionRevoked, enrolment: [16]byte{2}, exception: [16]byte{3}, policyID: "macos", ruleID: "firewall"},
		"grant no end": {name: PostureExceptionGranted, actor: [16]byte{1}, enrolment: [16]byte{2}, exception: [16]byte{3}, policyID: "macos", ruleID: "firewall"},
	} {
		if _, err := postgresEvent(entry); err == nil {
			t.Errorf("%s: recorded", name)
		}
	}
}

func TestPostureExceptionEventsAreInTheKnownVocabulary(t *testing.T) {
	t.Parallel()
	known := KnownFoundationEventNames()
	if !slices.IsSorted(known) {
		t.Fatal("known event names are not sorted")
	}
	for _, name := range []FoundationEventName{PostureExceptionGranted, PostureExceptionRevoked} {
		if !slices.Contains(known, string(name)) {
			t.Errorf("%s is missing from the known vocabulary", name)
		}
	}
}

func TestPostureRuleSwitchFactsNameOnlyThePolicyAndRule(t *testing.T) {
	t.Parallel()
	for switchedOff, event := range map[bool]FoundationEventName{true: PostureRuleSwitchedOff, false: PostureRuleSwitchedOn} {
		entry, err := NewPostureRuleSwitchEvent(postureActor, "macos", "password-required", switchedOff)
		if err != nil {
			t.Fatal(err)
		}
		record, err := postgresEvent(entry)
		if err != nil || record.eventType != string(event) || record.actor.String() != postureActor || record.subject.Valid || record.actorDevice.Valid ||
			string(record.data) != `{"schemaVersion":1,"policyId":"macos","ruleId":"password-required"}` {
			t.Fatalf("%s record = %#v data=%s err=%v", event, record, record.data, err)
		}
	}
	canary := "Rule <canary>"
	for name, build := range map[string]func() (Entry, error){
		"actor": func() (Entry, error) { return NewPostureRuleSwitchEvent(canary, "macos", "firewall", true) },
		"nil": func() (Entry, error) {
			return NewPostureRuleSwitchEvent("00000000-0000-0000-0000-000000000000", "macos", "firewall", true)
		},
		"policy": func() (Entry, error) { return NewPostureRuleSwitchEvent(postureActor, canary, "firewall", true) },
		"rule":   func() (Entry, error) { return NewPostureRuleSwitchEvent(postureActor, "macos", canary, false) },
	} {
		if entry, err := build(); err == nil || entry != nil {
			t.Errorf("%s: accepted %#v", name, entry)
		}
	}
}

func TestPostureDeviceNonCompliantFactIsServerOwnedAndValueFree(t *testing.T) {
	t.Parallel()
	entry, err := NewPostureDeviceNonCompliantEvent(Server(), postureEnrolment, "ios")
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil || record.eventType != string(PostureDeviceNonCompliant) || record.actor.Valid || record.actorDevice.Valid || record.subject.String() != postureEnrolment ||
		string(record.data) != `{"schemaVersion":1,"policyId":"ios"}` {
		t.Fatalf("record = %#v data=%s err=%v", record, record.data, err)
	}
	for name, build := range map[string]func() (Entry, error){
		"no server": func() (Entry, error) { return NewPostureDeviceNonCompliantEvent(nil, postureEnrolment, "ios") },
		"subject":   func() (Entry, error) { return NewPostureDeviceNonCompliantEvent(Server(), "device one", "ios") },
		"policy": func() (Entry, error) {
			return NewPostureDeviceNonCompliantEvent(Server(), postureEnrolment, "iOS policy")
		},
	} {
		if entry, err := build(); err == nil || entry != nil {
			t.Errorf("%s: accepted %#v", name, entry)
		}
	}
	known := KnownFoundationEventNames()
	for _, name := range []FoundationEventName{PostureRuleSwitchedOff, PostureRuleSwitchedOn, PostureDeviceNonCompliant} {
		if !slices.Contains(known, string(name)) {
			t.Errorf("%s is missing from the known vocabulary", name)
		}
	}
}

func TestPostureIOSUpdateDelayFactCarriesNoValue(t *testing.T) {
	t.Parallel()
	entry, err := NewPostureIOSUpdateDelaySetEvent(postureActor)
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil || record.eventType != string(PostureIOSUpdateDelaySet) || record.actor.String() != postureActor || record.subject.Valid || record.actorDevice.Valid ||
		string(record.data) != `{"schemaVersion":1}` {
		t.Fatalf("record = %#v data=%s err=%v", record, record.data, err)
	}
	for name, actor := range map[string]string{"free text": "Delay <canary>", "nil": "00000000-0000-0000-0000-000000000000", "empty": ""} {
		if entry, err := NewPostureIOSUpdateDelaySetEvent(actor); err == nil || entry != nil {
			t.Errorf("%s: accepted %#v", name, entry)
		}
	}
	if !slices.Contains(KnownFoundationEventNames(), string(PostureIOSUpdateDelaySet)) {
		t.Errorf("%s is missing from the known vocabulary", PostureIOSUpdateDelaySet)
	}
}

func TestPostureMacOSUpdateDelayFactCarriesNoValue(t *testing.T) {
	t.Parallel()
	entry, err := NewPostureMacOSUpdateDelaySetEvent(postureActor)
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil || record.eventType != "posture.macos-update-delay.set" || record.actor.String() != postureActor || record.subject.Valid || record.actorDevice.Valid ||
		string(record.data) != `{"schemaVersion":1}` {
		t.Fatalf("record = %#v data=%s err=%v", record, record.data, err)
	}
	for name, actor := range map[string]string{"free text": "Delay <canary>", "nil": "00000000-0000-0000-0000-000000000000", "empty": ""} {
		if entry, err := NewPostureMacOSUpdateDelaySetEvent(actor); err == nil || entry != nil {
			t.Errorf("%s: accepted %#v", name, entry)
		}
	}
	if !slices.Contains(KnownFoundationEventNames(), string(PostureMacOSUpdateDelaySet)) {
		t.Errorf("%s is missing from the known vocabulary", PostureMacOSUpdateDelaySet)
	}
}
