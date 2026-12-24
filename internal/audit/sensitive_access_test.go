package audit

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestEndpointSecretMetadataConstructorsCloseShape(t *testing.T) {
	t.Parallel()
	const actor = "11111111-1111-4111-8111-111111111111"
	const secret = "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct {
		name    string
		build   func() (Entry, error)
		subject bool
		data    string
	}{
		{"empty list", func() (Entry, error) { return NewEndpointSecretMetadataList(actor, 0) }, false, `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"list","stepUp":"session","itemCount":0}`},
		{"list", func() (Entry, error) { return NewEndpointSecretMetadataList(actor, 3) }, false, `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"list","stepUp":"session","itemCount":3}`},
		{"detail", func() (Entry, error) { return NewEndpointSecretMetadataDetail(actor, secret) }, true, `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"detail","stepUp":"session"}`},
		{"legacy constructor now metadata only", func() (Entry, error) { return NewSensitiveValueRead(actor, secret) }, true, `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"detail","stepUp":"session"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := tc.build()
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil {
				t.Fatal(err)
			}
			var got, want any
			if json.Unmarshal(record.data, &got) != nil || json.Unmarshal([]byte(tc.data), &want) != nil {
				t.Fatal("invalid JSON")
			}
			if record.eventType != string(SensitiveValueRead) || !record.actor.Valid || record.actorDevice.Valid || record.subject.Valid != tc.subject || !reflect.DeepEqual(got, want) {
				t.Fatalf("record=%#v", record)
			}
		})
	}
	for _, build := range []func() (Entry, error){
		func() (Entry, error) { return NewEndpointSecretMetadataList("", 0) },
		func() (Entry, error) { return NewEndpointSecretMetadataList(actor, -1) },
		func() (Entry, error) { return NewEndpointSecretMetadataDetail(actor, "") },
		func() (Entry, error) {
			return NewEndpointSecretMetadataDetail("00000000-0000-0000-0000-000000000000", secret)
		},
		func() (Entry, error) { return NewEndpointSecretMetadataDetail(actor, "arbitrary text") },
	} {
		if _, err := build(); err == nil {
			t.Fatal("invalid metadata entry accepted")
		}
	}
}
