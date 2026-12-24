package notification

import "github.com/m7kni/brewmdm-control-plane/internal/outbox"

func prioritise(eventType EventType, event outbox.Event) outbox.Event {
	if eventAdmission[eventType] == admitSecurity {
		return outbox.Urgent(event)
	}
	return event
}
