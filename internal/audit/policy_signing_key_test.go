package audit

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPolicySigningKeyEntriesNameTheKeysAndTheActor(t *testing.T) {
	t.Parallel()
	actor, other := uuid.MustParse("33333333-3333-4333-8333-333333333333"), uuid.MustParse("44444444-4444-4444-8444-444444444444")
	fact := PolicySigningKey{Actor: actor, Session: other, Epoch: 1, Fingerprint: bytes.Repeat([]byte{0xab}, 32), DevicesLeft: 3, At: time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)}
	byAgent := fact
	byAgent.Session, byAgent.AgentCredential = uuid.Nil, other
	next := bytes.Repeat([]byte{0xcd}, 32)
	head := `{"schemaVersion":1,"epoch":1,"fingerprint":"` + strings.Repeat("ab", 32) + `","devicesLeft":3,`
	tail := `,"nextEpoch":2,"nextFingerprint":"` + strings.Repeat("cd", 32) + `","chain":`
	for name, test := range map[string]struct {
		build       func() (Entry, error)
		event, data string
	}{
		"changed by a person": {func() (Entry, error) { return NewPolicySigningKeyChanged(fact, 2, next, true) },
			"policy.signing-key.changed", head + `"sessionId":"` + other.String() + `"` + tail + `"signed"}`},
		"chain broken by an agent credential": {func() (Entry, error) { return NewPolicySigningKeyChanged(byAgent, 2, next, false) },
			"policy.signing-key.changed", head + `"agentCredentialId":"` + other.String() + `"` + tail + `"broken"}`},
		"retired": {func() (Entry, error) { return NewPolicySigningKeyRetired(fact) },
			"policy.signing-key.retired", head + `"sessionId":"` + other.String() + `"}`},
	} {
		entry, err := test.build()
		if err != nil {
			t.Errorf("%s: build: %v", name, err)
			continue
		}
		record, err := postgresEvent(entry)
		if err != nil || record.eventType != test.event || record.actor.Bytes != actor || record.subject.Valid || !record.occurredAt.Equal(fact.At) || string(record.data) != test.data {
			t.Errorf("%s: record = %+v data = %s, %v", name, record, record.data, err)
		}
	}
	both := fact
	both.AgentCredential = other
	if _, err := NewPolicySigningKeyRetired(both); err == nil {
		t.Error("an entry with two actors was accepted")
	}
	if _, err := NewPolicySigningKeyChanged(fact, 3, next, true); err == nil {
		t.Error("a change that skips an epoch was accepted")
	}
}
