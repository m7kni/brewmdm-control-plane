package audit

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestAgentRolloutEntriesAreRecorded sends every automatic agent enrolment
// entry through the dispatch Append uses. An entry it does not know fails the
// whole transaction, which for a sent token is the Mac's own MDM check-in.
func TestAgentRolloutEntriesAreRecorded(t *testing.T) {
	t.Parallel()
	enrolment, delivery := uuid.MustParse("11111111-1111-4111-8111-111111111111"), uuid.MustParse("22222222-2222-4222-8222-222222222222")
	actor, other := uuid.MustParse("33333333-3333-4333-8333-333333333333"), uuid.MustParse("44444444-4444-4444-8444-444444444444")
	fact := MDMAgentRolloutDelivery{Enrolment: enrolment, Delivery: delivery, Attempt: 2, At: time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)}
	head := `{"schemaVersion":1,"deliveryId":"` + delivery.String() + `","attempt":2`
	for name, test := range map[string]struct {
		build func() (Entry, error)
		event string
		actor bool
		data  string
	}{
		"retry by a person": {func() (Entry, error) { return NewMDMAgentRolloutRetryRequested(fact, actor, other, uuid.Nil) },
			"mdm.agent-rollout.retry-requested", true, head + `,"sessionId":"` + other.String() + `"}`},
		"retry by an agent credential": {func() (Entry, error) { return NewMDMAgentRolloutRetryRequested(fact, actor, uuid.Nil, other) },
			"mdm.agent-rollout.retry-requested", true, head + `,"agentCredentialId":"` + other.String() + `"}`},
		"token sent": {func() (Entry, error) { return NewMDMAgentRolloutTokenDelivered(fact) },
			"mdm.agent-rollout.token-delivered", false, head + "}"},
		"closed": {func() (Entry, error) { return NewMDMAgentRolloutDeliverySettled(fact, "expired", uuid.Nil) },
			"mdm.agent-rollout.delivery-settled", false, head + `,"outcome":"expired"}`},
		"enrolled": {func() (Entry, error) { return NewMDMAgentRolloutDeliverySettled(fact, "enrolled", other) },
			"mdm.agent-rollout.delivery-settled", false, head + `,"outcome":"enrolled","endpointId":"` + other.String() + `"}`},
	} {
		entry, err := test.build()
		if err != nil {
			t.Errorf("%s: build: %v", name, err)
			continue
		}
		record, err := postgresEvent(entry)
		if err != nil {
			t.Errorf("%s: record: %v", name, err)
			continue
		}
		if record.eventType != test.event || record.actor.Valid != test.actor || record.actorDevice.Valid || record.subject.Bytes != enrolment || !record.occurredAt.Equal(fact.At) || string(record.data) != test.data {
			t.Errorf("%s: record = %+v data = %s", name, record, record.data)
		}
	}
}
