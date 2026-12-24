package outbox

import (
	"testing"
	"time"
)

func TestDecodeDeliveryRejectsUnknownAndMixedPayloads(t *testing.T) {
	t.Parallel()

	base := Claim{
		ID:         "2de90e2e-093d-4a1b-8219-0172d869162a",
		Generation: 1,
		LeaseUntil: time.Now().Add(time.Minute),
	}
	tests := map[string]Claim{
		"unknown topic": {
			ID: base.ID, Generation: base.Generation, LeaseUntil: base.LeaseUntil,
			Topic: "unknown", Payload: []byte(`{"auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`),
		},
		"audit payload contains report member": {
			ID: base.ID, Generation: base.Generation, LeaseUntil: base.LeaseUntil,
			Topic: string(TopicAuditEventRecorded), Payload: []byte(`{"auditEventId":"123e4567-e89b-42d3-a456-426614174000","reportDigestId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f"}`),
		},
		"report payload contains audit member": {
			ID: base.ID, Generation: base.Generation, LeaseUntil: base.LeaseUntil,
			Topic: string(TopicReportDigestReady), Payload: []byte(`{"reportDigestId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f","auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`),
		},
		"report payload uses wrong member": {
			ID: base.ID, Generation: base.Generation, LeaseUntil: base.LeaseUntil,
			Topic: string(TopicReportDigestReady), Payload: []byte(`{"auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`),
		},
		"report digest identity is nil": {
			ID: base.ID, Generation: base.Generation, LeaseUntil: base.LeaseUntil,
			Topic: string(TopicReportDigestReady), Payload: []byte(`{"reportDigestId":"00000000-0000-0000-0000-000000000000"}`),
		},
		"notification payload contains audit member": {
			ID: base.ID, Generation: base.Generation, LeaseUntil: base.LeaseUntil,
			Topic: string(TopicNotificationDeliveryRequested), Payload: []byte(`{"subscriptionId":"123e4567-e89b-42d3-a456-426614174000","eventRecordId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f","auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`),
		},
	}
	for name, claim := range tests {
		claim := claim
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if delivery, err := decodeDelivery(claim); err == nil || delivery != (Delivery{}) {
				t.Fatalf("decodeDelivery() = %#v, %v; want closed rejection", delivery, err)
			}
		})
	}
}

// Fan-out records have their own topic; the former reserved delivery address
// and a payload with extra fields are both rejected by the consumer.
func TestFanOutAddressBelongsToTheFanOutEventAlone(t *testing.T) {
	t.Parallel()
	const record = "76ed11f7-dd90-45a7-86e8-3c60a226ba0f"
	if _, err := NotificationDeliveryRequested(everySubscriptionID, record); err == nil {
		t.Fatal("a single delivery was addressed to every subscription")
	}
	if _, err := NotificationFanOutRequested("not-a-record"); err == nil {
		t.Fatal("fan-out accepted an invalid record")
	}
	event, err := NotificationFanOutRequested(record)
	if err != nil {
		t.Fatal(err)
	}
	topic, payload, err := postgresEvent(event)
	if err != nil || topic != "notification.fan-out-requested" || payload != `{"eventRecordId":"`+record+`"}` {
		t.Fatalf("fan-out event = %s %s %v", topic, payload, err)
	}
	oldPayload := []byte(`{"subscriptionId":"` + everySubscriptionID + `","eventRecordId":"` + record + `"}`)
	for _, topic := range []Topic{TopicNotificationDeliveryRequested, TopicNotificationFanOutRequested} {
		if _, err := decodeDelivery(Claim{ID: record, Generation: 1, Attempts: 1, LeaseUntil: time.Now().Add(time.Minute), Topic: topic.String(), Payload: oldPayload}); err == nil {
			t.Fatalf("decoded a legacy address on %s", topic)
		}
	}
	if _, err := decodeDelivery(Claim{ID: record, Generation: 1, Attempts: 1, LeaseUntil: time.Now().Add(time.Minute), Topic: topic, Payload: []byte(`{"eventRecordId":"00000000-0000-0000-0000-000000000000"}`)}); err == nil {
		t.Fatal("decoded a nil fan-out identity")
	}
	if got := TopicNotificationFanOutRequested.String(); got != "notification.fan-out-requested" {
		t.Fatalf("telemetry topic = %q", got)
	}
}

func TestDecodeDeliveryProducesClosedTopicUnion(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		claim Claim
		want  Delivery
	}{
		"audit": {
			claim: Claim{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Generation: 1, LeaseUntil: time.Now().Add(time.Minute), Topic: string(TopicAuditEventRecorded), Payload: []byte(`{"auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`)},
			want:  Delivery{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Topic: TopicAuditEventRecorded, AuditEventID: "123e4567-e89b-42d3-a456-426614174000"},
		},
		"report": {
			claim: Claim{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Generation: 1, LeaseUntil: time.Now().Add(time.Minute), Topic: string(TopicReportDigestReady), Payload: []byte(`{"reportDigestId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f"}`)},
			want:  Delivery{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Topic: TopicReportDigestReady, ReportDigestID: "76ed11f7-dd90-45a7-86e8-3c60a226ba0f"},
		},
		"notification": {
			claim: Claim{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Generation: 1, LeaseUntil: time.Now().Add(time.Minute), Attempts: 1, Topic: string(TopicNotificationDeliveryRequested), Payload: []byte(`{"subscriptionId":"123e4567-e89b-42d3-a456-426614174000","eventRecordId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f"}`)},
			want:  Delivery{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Topic: TopicNotificationDeliveryRequested, NotificationSubscriptionID: "123e4567-e89b-42d3-a456-426614174000", NotificationEventRecordID: "76ed11f7-dd90-45a7-86e8-3c60a226ba0f", Attempts: 1},
		},
		"notification fan-out": {
			claim: Claim{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Generation: 1, LeaseUntil: time.Now().Add(time.Minute), Attempts: 1, Topic: string(TopicNotificationFanOutRequested), Payload: []byte(`{"eventRecordId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f"}`)},
			want:  Delivery{ID: "2de90e2e-093d-4a1b-8219-0172d869162a", Topic: TopicNotificationFanOutRequested, NotificationEventRecordID: "76ed11f7-dd90-45a7-86e8-3c60a226ba0f", Attempts: 1},
		},
	}
	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := decodeDelivery(test.claim); err != nil || got != test.want {
				t.Fatalf("decodeDelivery() = %#v, %v; want %#v", got, err, test.want)
			}
		})
	}
}
