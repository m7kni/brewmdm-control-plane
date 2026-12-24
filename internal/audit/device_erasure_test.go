package audit

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDeviceErasedKeepsOnlyTheSerialNumber(t *testing.T) {
	t.Parallel()
	actor, device, at := uuid.New(), uuid.New(), time.Unix(1785753950, 0).UTC()
	for serial, want := range map[string]string{
		"":         `{"schemaVersion":1,"serialNumber":null}`,
		"SERIAL01": `{"schemaVersion":1,"serialNumber":"SERIAL01"}`,
	} {
		entry, err := NewDeviceErased(actor, device, serial, at)
		if err != nil {
			t.Fatal(err)
		}
		record, err := postgresEvent(entry)
		if err != nil || record.eventType != "device.erased" || record.actor.Bytes != actor || record.subject.Bytes != device ||
			record.actorDevice.Valid || !record.occurredAt.Equal(at) || string(record.data) != want {
			t.Fatalf("record = %#v data %s, %v", record, record.data, err)
		}
	}
	for name, build := range map[string]func() (Entry, error){
		"no actor":      func() (Entry, error) { return NewDeviceErased(uuid.Nil, device, "", at) },
		"no device":     func() (Entry, error) { return NewDeviceErased(actor, uuid.Nil, "", at) },
		"no time":       func() (Entry, error) { return NewDeviceErased(actor, device, "", time.Time{}) },
		"local time":    func() (Entry, error) { return NewDeviceErased(actor, device, "", at.Local()) },
		"unstorable":    func() (Entry, error) { return NewDeviceErased(actor, device, "a\x00b", at) },
		"invalid UTF-8": func() (Entry, error) { return NewDeviceErased(actor, device, "\xff", at) },
	} {
		if entry, err := build(); err == nil {
			t.Errorf("%s: accepted %#v", name, entry)
		}
	}
	if !slices.Contains(KnownFoundationEventNames(), string(DeviceErased)) {
		t.Fatal("device.erased is missing from the known vocabulary, so the audit timeline cannot filter it")
	}
}
