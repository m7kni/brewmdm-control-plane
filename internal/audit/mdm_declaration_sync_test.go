package audit

import (
	"testing"
	"time"
)

func TestMDMDeclarativeSyncRequestedIsClosedAndUserAttributed(t *testing.T) {
	const actor = "11111111-1111-4111-8111-111111111111"
	const enrolment = "22222222-2222-4222-8222-222222222222"
	const command = "33333333-3333-4333-8333-333333333333"
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	entry, err := NewMDMDeclarativeSyncRequested(actor, enrolment, command, token, time.Date(2026, time.September, 16, 12, 34, 56, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	if record.eventType != string(MDMDeclarativeSyncRequested) || !record.actor.Valid || record.actorDevice.Valid || !record.subject.Valid || string(record.data) != `{"schemaVersion":1,"commandUuid":"33333333-3333-4333-8333-333333333333","declarationsToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}` {
		t.Fatalf("sync audit record = %#v", record)
	}
	for _, test := range []struct {
		name, actor, enrolment, command, token string
		at                                     time.Time
	}{
		{name: "invalid actor", actor: "not-a-uuid", enrolment: enrolment, command: command, token: token, at: time.Now().UTC()},
		{name: "invalid token", actor: actor, enrolment: enrolment, command: command, token: "not-a-token", at: time.Now().UTC()},
		{name: "non-UTC time", actor: actor, enrolment: enrolment, command: command, token: token, at: time.Now()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewMDMDeclarativeSyncRequested(test.actor, test.enrolment, test.command, test.token, test.at); err == nil {
				t.Fatal("constructor accepted malformed sync audit facts")
			}
		})
	}
}
