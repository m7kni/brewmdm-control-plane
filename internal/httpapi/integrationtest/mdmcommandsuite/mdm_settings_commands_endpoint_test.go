package mdmcommandsuite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

func TestMDMSettingsCommandsEndpointRename(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	device := uuid.New()
	oidcExec(t, h, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 SELECT $1,'Studio','test','active',clock_timestamp(),user_id,'macos','/opt/homebrew' FROM sessions`, device)
	oidcExec(t, h, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),'settings-device',$1,'verified','verified','{}',sha256('fixture'),clock_timestamp())`, device)
	const native = `{"command":"Settings","item":"DeviceName","deviceName":"Studio Mac"}`
	bound := func(id string) string {
		return fmt.Sprintf(`{"command":"Settings","item":"DeviceName","deviceName":"Studio Mac","expectedDeviceId":%q}`, id)
	}
	body, key := bound(device.String()), uuid.NewString()
	sendTo := func(enrolment, request, requestKey string, want int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		response := httptest.NewRecorder()
		r := settingsCommandRequest(token, csrf, request, requestKey).WithContext(ctx)
		r.URL.Path = "/api/v1/mdm/enrolments/" + enrolment + "/settings-commands"
		router.ServeHTTP(response, r)
		if response.Code != want {
			t.Fatalf("%s: got %d, want %d: %s", request, response.Code, want, response.Body.String())
		}
		if want == 202 {
			var receipt settings.Receipt
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.EnrolmentID.String() != enrolment || receipt.State != "queued" {
				t.Fatalf("receipt for %s: %s, err=%v", enrolment, response.Body.String(), err)
			}
			var total, matching int
			err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE c.command_uuid=$2 AND q.state='queued')
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1`, enrolment, receipt.CommandUUID.String()).Scan(&total, &matching)
			if err != nil || total != 1 || matching != 1 {
				t.Fatalf("queue for %s: total=%d matching receipt=%d err=%v", enrolment, total, matching, err)
			}
		}
	}
	send := func(request string, want int) {
		t.Helper()
		sendTo(settingsTestEnrolment, request, key, want)
	}
	// Prove both pairs can independently queue before crossing them. A fresh
	// key for each refusal rules out a fingerprint conflict as the reason.
	settingsExec(t, h, `UPDATE mdm_devices SET operating_system='macOS',platform='macos',model_family='Mac'`)
	second, other := uuid.New(), uuid.NewString()
	oidcExec(t, h, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 SELECT $1,'Office','test','active',clock_timestamp(),user_id,'macos','/opt/homebrew' FROM sessions`, second)
	settingsExec(t, h, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES('office-device','macOS','26.0','macos','Mac')`)
	oidcExec(t, h, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
 VALUES($1,'office-device','office-device','device','com.apple.mgmt.test','office','bb',true,1)`, other)
	oidcExec(t, h, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, other)
	oidcExec(t, h, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),'office-device',$1,'verified','verified','{}',sha256('office'),clock_timestamp())`, second)
	send(body, 202)
	assertSettingsEffects(t, h, 1)
	secondBody := bound(second.String())
	sendTo(other, secondBody, uuid.NewString(), 202)
	assertSettingsEffects(t, h, 2)
	sendTo(other, body, uuid.NewString(), 409)
	assertSettingsEffects(t, h, 2)
	sendTo(settingsTestEnrolment, secondBody, uuid.NewString(), 409)
	assertSettingsEffects(t, h, 2)
	admittedKey := key
	key = uuid.NewString()
	for _, invalid := range []string{"", "not-an-id", uuid.Nil.String()} {
		send(bound(invalid), 400)
	}
	send(fmt.Sprintf(`{"command":"Settings","item":"Bluetooth","enabled":true,"expectedDeviceId":%q}`, device.String()), 400)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true WHERE device_channel_id='settings-device'`)
	settingsExec(t, h, `UPDATE mdm_devices SET operating_system='iOS',platform='ios',model_family='iPhone' WHERE device_channel_id='settings-device'`)
	send(body, 409) // An otherwise eligible iPhone is not the Mac endpoint.
	settingsExec(t, h, `UPDATE mdm_devices SET operating_system='macOS',platform='macos',model_family='Mac'`)
	send(bound(uuid.NewString()), 409)
	settingsExec(t, h, `UPDATE mdm_agent_device_correlations SET status='high',confidence='high'`)
	send(body, 409)
	settingsExec(t, h, `UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified'`)
	settingsExec(t, h, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES('other-channel','macOS','26.0','macos','Mac')`)
	oidcExec(t, h, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),'other-channel',$1,'high','high','{}',sha256('other'),clock_timestamp())`, device)
	send(body, 409) // Even an inactive second channel makes the record ambiguous.
	settingsExec(t, h, `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none' WHERE device_channel_id='other-channel'`)
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191-2048`)
	send(body, 400)
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191`)
	assertSettingsEffects(t, h, 2)
	key = admittedKey
	send(body, 202)
	send(native, 409) // The unbound request must not share the bound fingerprint.
	assertSettingsEffects(t, h, 2)

	// No endpoint contention: only the non-waiting channel lock can refuse.
	channelTx, err := h.ApplicationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = channelTx.Rollback(t.Context()) }()
	if err := mdm.LockDeviceChannel(t.Context(), channelTx, "settings-device"); err != nil {
		t.Fatal(err)
	}
	sendTo(settingsTestEnrolment, body, uuid.NewString(), 409)
	if err := channelTx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertSettingsEffects(t, h, 2)

	// A manual unbind owns both locks but has not committed. The old verified
	// link is still visible to an unlocked read. Neither a replay nor a fresh
	// admission may use it or wait for the channel while holding an endpoint.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Reconciliation takes just the endpoint first. A channel-only guard
	// would still return the receipt here while a second link is being made.
	if err := mdm.LockCorrelationTargets(ctx, tx, []uuid.UUID{device}, nil); err != nil {
		t.Fatal(err)
	}
	send(body, 409)
	if err := mdm.LockCorrelationChange(ctx, tx, "settings-device", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='uncorrelated',confidence='none',agent_device_id=NULL WHERE device_channel_id='settings-device'`); err != nil {
		t.Fatal(err)
	}
	send(body, 409)
	original := key
	key = uuid.NewString()
	send(body, 409)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	send(body, 409)
	key = original
	send(body, 409)
	assertSettingsEffects(t, h, 2)
}
