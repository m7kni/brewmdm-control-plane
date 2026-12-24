package mdmcommandsuite

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

func TestMDMDestructiveBrowserConfirmationBindsCurrentSerialToExactEnrolment(t *testing.T) {
	t.Parallel()
	f := newDestructiveRouteFixture(t, "admin")
	const serial = "synthetic-serial-A"
	const changedSerial = "synthetic-serial-B"
	other := uuid.NewString()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const setSerial = `UPDATE mdm_devices SET serial_number=$1 WHERE device_channel_id='destructive-device'`
	exec(setSerial, serial)
	exec(`INSERT INTO mdm_devices(device_channel_id,serial_number) VALUES('synthetic-other-device',$1)`, serial)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
		VALUES($1,'synthetic-other-device','synthetic-other-device','device',true,'com.apple.mgmt.test','magic','aa',1)`, other)

	post := func(verbTarget, typed, key string) (int, string) {
		t.Helper()
		body := `{"command":"EraseDevice","confirmation":"ERASE ` + verbTarget + `"`
		if typed != "" {
			body += `,"confirmationSerial":"` + typed + `"`
		}
		response := f.post(t, body+`}`, key)
		return response.Code, response.Body.String()
	}
	refuse := func(verbTarget, typed string) {
		t.Helper()
		status, body := post(verbTarget, typed, "synthetic-serial-test-"+uuid.NewString())
		if status != http.StatusBadRequest || !strings.Contains(body, `"parameter":"confirmation"`) {
			t.Errorf("confirmation refusal: status=%d; want 400 with confirmation parameter", status)
		}
	}
	refuse(destructiveEnrolment, "")     // A browser may not bypass the serial check.
	refuse(destructiveEnrolment, serial) // Two active channels have the serial.
	exec(`UPDATE mdm_devices SET serial_number=$1 WHERE device_channel_id='synthetic-other-device'`, strings.ToLower(serial))
	refuse(destructiveEnrolment, serial) // A case-only spelling is still ambiguous.
	exec(`UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, other)
	refuse(other, serial) // A matching serial cannot substitute for the selected enrolment.
	exec(setSerial, nil)
	refuse(destructiveEnrolment, serial) // No usable serial on the target.
	exec(setSerial, changedSerial)
	exec(`DELETE FROM mdm_device_os_observations WHERE device_channel_id='destructive-device'`)
	refuse(destructiveEnrolment, serial) // The serial changed; even an OS refresh must not queue.
	refuse(destructiveEnrolment, strings.ToLower(changedSerial))

	assertEffects := func(want int) {
		t.Helper()
		var commands, queued, receipts, audits int
		var allBound bool
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT
		 (SELECT count(*) FROM mdm_commands),
		 (SELECT count(*) FROM mdm_enrolment_queue),
		 (SELECT count(*) FROM mdm_remote_operation_receipts WHERE actor_user_id=$2),
		 (SELECT count(*) FROM audit_events WHERE actor_user_id=$2 AND event_type='mdm.destructive-command.requested'),
		 NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue WHERE enrolment_id<>$1)
		 AND NOT EXISTS(SELECT 1 FROM audit_events WHERE actor_user_id=$2 AND event_type='mdm.destructive-command.requested' AND subject_id IS DISTINCT FROM $1)`, destructiveEnrolment, f.user).
			Scan(&commands, &queued, &receipts, &audits, &allBound); err != nil {
			t.Fatal(err)
		}
		if commands != want || queued != want || receipts != want || audits != want || !allBound {
			t.Fatalf("effects: commands=%d queue=%d receipts=%d audit=%d exactTarget=%t; want %d each on the selected enrolment", commands, queued, receipts, audits, allBound, want)
		}
	}
	assertEffects(0)
	exec(`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
		SELECT device_channel_id,os_version,clock_timestamp(),authentication_generation,'authenticate',authentication_generation
		FROM mdm_devices WHERE device_channel_id='destructive-device'`)
	const key = "synthetic-serial-confirmation-key"
	status, body := post(destructiveEnrolment, changedSerial, key)
	var receipt destructive.Receipt
	if err := json.Unmarshal([]byte(body), &receipt); status != http.StatusAccepted || err != nil || receipt.EnrolmentID.String() != destructiveEnrolment || receipt.Command != destructive.CommandEraseDevice || receipt.State != "queued" {
		t.Fatalf("valid confirmation: status=%d; want a queued receipt for the selected enrolment", status)
	}
	// An exact replay reuses the receipt; it cannot queue for the new serial.
	exec(setSerial, serial)
	if replayStatus, replay := post(destructiveEnrolment, changedSerial, key); replayStatus != status || replay != body {
		t.Fatalf("exact replay after serial change: status=%d; want the original receipt", replayStatus)
	}
	if conflict, _ := post(destructiveEnrolment, serial, key); conflict != http.StatusConflict {
		t.Fatalf("changed confirmation reused receipt: status=%d", conflict)
	}
	assertEffects(1)
}
