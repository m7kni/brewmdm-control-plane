package audit

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDeviceGroupRuleChangedIsAClosedFactWithoutTheRule(t *testing.T) {
	t.Parallel()
	actor, group, token := uuid.MustParse("11111111-1111-4111-8111-111111111111"), uuid.MustParse("22222222-2222-4222-8222-222222222222"), uuid.MustParse("33333333-3333-4333-8333-333333333333")
	at := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	fact := DeviceGroupRule{Actor: actor, Group: group, Change: DeviceGroupRuleReplaced, RuleDigest: [32]byte{0xab}, At: at}
	const digest = "ab00000000000000000000000000000000000000000000000000000000000000"
	agent := fact
	agent.AgentCredential = token
	for name, test := range map[string]struct {
		fact DeviceGroupRule
		data string
	}{
		"person": {fact, `{"change":"replaced","ruleDigest":"` + digest + `","schemaVersion":1}`},
		"agent":  {agent, `{"agentCredentialId":"` + token.String() + `","change":"replaced","ruleDigest":"` + digest + `","schemaVersion":1}`},
	} {
		entry, err := NewDeviceGroupRule(test.fact)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		record, err := postgresEvent(entry)
		if err != nil || record.eventType != "device-group.rule.changed" || record.actor.Bytes != actor || !record.actor.Valid || record.subject.Bytes != group || !record.subject.Valid || record.actorDevice.Valid || !record.occurredAt.Equal(at) || string(record.data) != test.data {
			t.Errorf("%s: record = %+v data = %s err = %v", name, record, record.data, err)
		}
	}
	for name, change := range map[string]func(*DeviceGroupRule){
		"no actor":       func(f *DeviceGroupRule) { f.Actor = uuid.Nil },
		"no group":       func(f *DeviceGroupRule) { f.Group = uuid.Nil },
		"no digest":      func(f *DeviceGroupRule) { f.RuleDigest = [32]byte{} },
		"no change":      func(f *DeviceGroupRule) { f.Change = "" },
		"unknown change": func(f *DeviceGroupRule) { f.Change = "removed" },
		"no time":        func(f *DeviceGroupRule) { f.At = time.Time{} },
		"local time":     func(f *DeviceGroupRule) { f.At = at.In(time.FixedZone("test", 3600)) },
	} {
		invalid := fact
		change(&invalid)
		if entry, err := NewDeviceGroupRule(invalid); err == nil || entry != nil {
			t.Errorf("%s: entry=%v err=%v", name, entry, err)
		}
	}
}
