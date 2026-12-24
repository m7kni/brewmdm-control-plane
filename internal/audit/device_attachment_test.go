package audit

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDeviceAttachmentEventsAreValueFreeAndAdmitted(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	actor := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	session := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	device := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	attachment := uuid.MustParse("44444444-4444-4444-8444-444444444444")
	cred := uuid.MustParse("55555555-5555-4555-8555-555555555555")
	use := uuid.MustParse("66666666-6666-4666-8666-666666666666")
	digest := strings.Repeat("a", 64)

	for _, event := range []FoundationEventName{DeviceAttachmentAdded, DeviceAttachmentRemoved} {
		if !slices.Contains(KnownFoundationEventNames(), string(event)) {
			t.Fatalf("%s is not in KnownFoundationEventNames", event)
		}
		entry, err := NewDeviceAttachment(DeviceAttachment{
			Event: event, Actor: actor, Session: session, Device: device, Attachment: attachment,
			ByteSize: 1024, SHA256: digest, At: now,
		})
		if err != nil {
			t.Fatalf("browser %s: %v", event, err)
		}
		rec, err := postgresEvent(entry)
		if err != nil {
			t.Fatalf("record browser %s: %v", event, err)
		}
		var data map[string]any
		if err := json.Unmarshal(rec.data, &data); err != nil {
			t.Fatal(err)
		}
		if len(data) != 5 || data["sessionId"] != session.String() || data["attachmentId"] != attachment.String() || data["sha256"] != digest || data["byteSize"] != float64(1024) {
			t.Fatalf("browser %s data = %s", event, rec.data)
		}

		agentEntry, err := NewDeviceAttachment(DeviceAttachment{
			Event: event, Actor: actor, AgentCredential: cred, AgentUse: use, Device: device, Attachment: attachment,
			ByteSize: 2048, SHA256: digest, At: now,
		})
		if err != nil {
			t.Fatalf("agent %s: %v", event, err)
		}
		agentRec, err := postgresEvent(agentEntry)
		if err != nil {
			t.Fatalf("record agent %s: %v", event, err)
		}
		var agentData map[string]any
		if err := json.Unmarshal(agentRec.data, &agentData); err != nil {
			t.Fatal(err)
		}
		if len(agentData) != 6 || agentData["agentCredentialId"] != cred.String() || agentData["agentUseId"] != use.String() {
			t.Fatalf("agent %s data = %s", event, agentRec.data)
		}
	}

	for name, bad := range map[string]DeviceAttachment{
		"zero bytes":       {Event: DeviceAttachmentAdded, Actor: actor, Session: session, Device: device, Attachment: attachment, ByteSize: 0, SHA256: digest, At: now},
		"uppercase sha256": {Event: DeviceAttachmentAdded, Actor: actor, Session: session, Device: device, Attachment: attachment, ByteSize: 1, SHA256: strings.Repeat("A", 64), At: now},
		"short sha256":     {Event: DeviceAttachmentAdded, Actor: actor, Session: session, Device: device, Attachment: attachment, ByteSize: 1, SHA256: "abc", At: now},
		"both principals":  {Event: DeviceAttachmentAdded, Actor: actor, Session: session, AgentCredential: cred, AgentUse: use, Device: device, Attachment: attachment, ByteSize: 1, SHA256: digest, At: now},
		"missing use":      {Event: DeviceAttachmentAdded, Actor: actor, AgentCredential: cred, Device: device, Attachment: attachment, ByteSize: 1, SHA256: digest, At: now},
		"unknown event":    {Event: DeviceDetailsChanged, Actor: actor, Session: session, Device: device, Attachment: attachment, ByteSize: 1, SHA256: digest, At: now},
		"nil attachment":   {Event: DeviceAttachmentRemoved, Actor: actor, Session: session, Device: device, ByteSize: 1, SHA256: digest, At: now},
	} {
		if _, err := NewDeviceAttachment(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
