package deviceread

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// BMC-0133.12: the device read tells an Owner whether this Mac can
// be released from Setup Assistant, only while the remote-operations route is
// composed. It is read-only and never queues anything.
func TestDeviceSetupAssistantReleaseMetadata(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startDeviceReadHarness(t)
	user, sid := seedDeviceReadSession(ctx, t, h)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	device := seedLockDevice(ctx, t, h, user, lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "27.0", appleSilicon: lockBool(true), supervised: lockBool(true), enabled: true})
	channel := "lock-state-" + device.String()
	exec(`UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id=$1`, channel)
	var enrolment uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1`, channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession}
	read := func(enabled bool) *SetupAssistantRelease {
		t.Helper()
		got, err := service.DeviceWithActions(ctx, session, device.String(), DeviceActions{SetupAssistantRelease: enabled})
		if err != nil {
			t.Fatal(err)
		}
		return got.MDM.SetupAssistantRelease
	}
	unavailable := func(name string, got *SetupAssistantRelease, ade bool) {
		t.Helper()
		if got == nil || got.Available || got.Reason == nil || *got.Reason == "" || got.ADE != ade || got.EnrolmentID != enrolment.String() {
			t.Fatalf("%s: %+v, want an unavailable release with a reason and ade=%v", name, got, ade)
		}
	}
	if got := read(false); got != nil {
		t.Fatalf("route off advertised the release: %+v", got)
	}
	unavailable("manual Mac", read(true), false)
	exec(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment)
	unavailable("no Setup Assistant report", read(true), true)
	exec(`INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at) VALUES($1,false,clock_timestamp())`, enrolment)
	if got := read(true); got == nil || got.AwaitingConfiguration == nil || *got.AwaitingConfiguration || got.ObservedAt == nil {
		t.Fatalf("configured Mac state: %+v", got)
	}
	unavailable("configured Mac", read(true), true)
	exec(`UPDATE mdm_setup_assistant_states SET awaiting_configuration=true WHERE enrolment_id=$1`, enrolment)
	if got := read(true); got == nil || !got.Available || got.Reason != nil || !got.ADE || got.AwaitingConfiguration == nil || !*got.AwaitingConfiguration {
		t.Fatalf("awaiting ADE Mac: %+v, want available", got)
	}
	exec(`UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS' WHERE device_channel_id=$1`, channel)
	if got := read(true); got == nil || !got.Available {
		t.Fatalf("awaiting supervised iPhone: %+v, want available", got)
	}
	exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, enrolment)
	if got := read(true); got != nil {
		t.Fatalf("unsupervised iPhone advertised the release: %+v", got)
	}
	exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment)
	exec(`UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS' WHERE device_channel_id=$1`, channel)
	command := uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceConfigured',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'queued')`, uuid.New(), enrolment, command)
	for _, state := range []string{"queued", "in_flight", "acknowledged"} {
		exec(`UPDATE mdm_enrolment_queue SET state=$2 WHERE command_id=$1`, command, state)
		unavailable("release "+state, read(true), true)
	}
	for _, state := range []string{"failed", "parked"} {
		exec(`UPDATE mdm_enrolment_queue SET state=$2,parked_at=CASE WHEN $2='parked' THEN clock_timestamp() END,park_reason=CASE WHEN $2='parked' THEN 'expired' END WHERE command_id=$1`, command, state)
		if got := read(true); got == nil || !got.Available {
			t.Fatalf("release %s: %+v, want available again", state, got)
		}
	}
	for _, tc := range []struct{ name, change, restore string }{
		{"non-Owner", `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`},
	} {
		exec(tc.change, user)
		if got := read(true); got != nil {
			t.Fatalf("%s saw the release: %+v", tc.name, got)
		}
		exec(tc.restore, user)
	}
	// The release is a routine remote operation (#1550), so the proof's age does
	// not hide it. A session whose identity ended reads nothing at all.
	exec(`UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, user)
	if _, err := service.DeviceWithActions(ctx, session, device.String(), DeviceActions{SetupAssistantRelease: true}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("read with an inactive identity = %v, want forbidden", err)
	}
	exec(`UPDATE oidc_identities SET state='active',disabled_at=NULL WHERE user_id=$1`, user)
	exec(`UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, enrolment)
	unavailable("disabled enrolment", read(true), true)
	var queued, audits int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested')`).Scan(&queued, &audits); err != nil || queued != 1 || audits != 0 {
		t.Fatalf("read caused effects: queue=%d audits=%d err=%v", queued, audits, err)
	}
}
