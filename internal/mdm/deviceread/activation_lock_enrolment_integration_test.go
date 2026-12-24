package deviceread

import (
	"testing"

	"github.com/google/uuid"
)

// #4378: the device record shows what the enrolment setting did for this
// enrolment, and nothing when the setting did not apply.
func TestAnEnrolmentShowsItsActivationLockAtEnrolment(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := t.Context()
	admin := resolutionSession(t, h, "admin")
	seed := func(query string, args ...any) {
		t.Helper()
		tx, err := h.AdminPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// The device's bridge and the setting's author are outside this read.
		if _, err = tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const channel = "locked-channel"
	enrolment, generation := uuid.New(), uuid.New()
	seed("INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'SERIAL','iPhone17,1','iOS','26.0','ios','iPhone',$2)", channel, generation)
	seed("INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,ade) VALUES ($1,$2,$2,'device','topic','magic','00',true,1,true)", enrolment, channel)
	seed("INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation) VALUES ($1,true,now(),now(),$2)", enrolment, generation)
	service, err := NewServiceWithUserEnrolment(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	require := func(step, want string) {
		t.Helper()
		detail, err := service.Enrolment(ctx, admin, enrolment.String())
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if detail.ActivationLockAtEnrolment != want {
			t.Fatalf("%s: outcome = %q, want %q", step, detail.ActivationLockAtEnrolment, want)
		}
	}
	require("setting off", "")
	seed("INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.ade.activationLock','true',1,gen_random_uuid(),gen_random_uuid(),now())")
	require("waiting", "pending")
	seed("UPDATE mdm_setup_assistant_states SET activation_lock_closed_generation=$1,activation_lock_unavailable_generation=$1 WHERE enrolment_id=$2", generation, enrolment)
	require("released without a request", "unavailable")
	seed("UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1", channel)
	require("a later enrolment that has not reported yet", "")
}
