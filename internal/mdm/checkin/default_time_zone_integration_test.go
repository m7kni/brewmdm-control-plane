package checkin

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// The default time zone goes once to each automated enrolment, the one after an
// erase included, and its refusal does not hold the phone in Setup Assistant
// (#4536).
func TestDefaultTimeZoneIsSentOnceForEachAutomatedEnrolment(t *testing.T) {
	phone := newErasedPhone(t, "layer")
	information, err := plist.Marshal(map[string]any{"QueryResponses": map[string]any{"IsSupervised": true, "TimeZone": "America/Los_Angeles"}})
	if err != nil {
		t.Fatal(err)
	}
	phone.information = information
	phone.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES('mdm.ade.defaultTimeZone','"Europe/London"',1,$1,$2,clock_timestamp())`, phone.ownerID(t), uuid.New())

	for enrolment := 1; enrolment <= 2; enrolment++ {
		if enrolment > 1 {
			queueErase(t, phone.f, phone.queue, phone.enrolment)
		}
		clear(phone.installed)
		clear(phone.unsourced)
		phone.served["DeviceConfigured"] = 0
		phone.reenrol(t, true)
		for round := 0; round < 6 && phone.served["DeviceConfigured"] == 0; round++ {
			phone.round(t)
		}
		if phone.served["DeviceConfigured"] != 1 {
			t.Fatalf("enrolment %d: DeviceConfigured served %d times after the time zone was refused, want 1", enrolment, phone.served["DeviceConfigured"])
		}
		// More inventory in the same enrolment sends nothing.
		phone.requestInformation(t)
		phone.round(t)
		if want := slices.Repeat([]string{"Europe/London"}, enrolment); !slices.Equal(phone.zones, want) {
			t.Fatalf("enrolment %d: time zones sent = %v, want %v", enrolment, phone.zones, want)
		}
	}
}

func (phone *erasedPhone) ownerID(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(phone.owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// requestInformation queues the inventory read that a schedule would.
func (phone *erasedPhone) requestInformation(t *testing.T) {
	t.Helper()
	command, commandUUID := uuid.New(), uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"IsSupervised"}}})
	if err != nil {
		t.Fatal(err)
	}
	phone.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',$3,now()+interval '1 day')`, command, commandUUID, raw)
	phone.exec(t, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,COALESCE((SELECT max(queue_position) FROM mdm_enrolment_queue WHERE enrolment_id=$2),0)+1,'queued')`, uuid.New(), phone.enrolment, command)
}
