package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func TestMountedConfirmedProfileReturn(t *testing.T) {
	for _, scenario := range []string{"complete", "native", "expired", "stale"} {
		t.Run(scenario, func(t *testing.T) { exerciseProfileReturn(t, scenario) })
	}
}

func exerciseProfileReturn(t *testing.T, scenario string) {
	op, id, predecessor := enrolledReturnPredecessor(t, scenario != "native")
	ctx, f := t.Context(), op.f
	owner, wifiID, _, wifi, post := op.requestFixture(ctx, t, id)
	request := func(key string) int { return post("RETURN TO SERVICE ", "profile", wifiID, key).Code }
	exec := func(sql string, args ...any) {
		t.Helper()
		if tag, err := f.h.MigrationPool().Exec(ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture update failed: %v", err)
		}
	}
	testdb.AssignCustomRole(t, f.h, owner.UserID, owner.UserID, "fleet.read", "device.destructive")
	if request(uuid.NewString()) != http.StatusForbidden {
		t.Fatal("destructive right alone did not refuse profile issuance")
	}
	exec(`UPDATE access_assignments SET role='owner',custom_role_id=NULL,current_role_event_id=NULL WHERE user_id=$1`, owner.UserID)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, owner.ID)
	if request(uuid.NewString()) == http.StatusAccepted {
		t.Fatal("stale step-up queued a profile return")
	}
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.ID)
	key := uuid.NewString()
	// The mounted fixture has one connection. A nested pool acquisition
	// under the queue transaction would stall until the request deadline.
	before := f.pool.Stat().CanceledAcquireCount()
	status := request(key)
	if f.pool.Stat().CanceledAcquireCount() != before {
		t.Fatal("profile return cancelled a pool acquisition during admission")
	}
	if status != http.StatusAccepted {
		t.Fatalf("confirmed profile return did not queue: HTTP %d", status)
	}
	if request(key) != http.StatusAccepted || request(uuid.NewString()) != http.StatusConflict {
		t.Fatal("receipt replay or competing handoff failed")
	}
	var challenge, profileHash []byte
	if err := f.pool.QueryRow(ctx, `SELECT r.challenge_sha256,r.profile_sha256 FROM mdm_rts_successor_handoffs h JOIN mdm_profile_issuance_receipts r ON r.id=h.profile_issuance_id JOIN mdm_sealed_command_bodies s USING(command_id) JOIN mdm_commands c ON c.id=h.command_id WHERE h.state='queued' AND h.mode='profile' AND h.predecessor_enrolment_id=$1 AND NOT h.preserve_apps AND NOT h.retry_enrollment AND h.successor_challenge_sha256 IS NULL AND (SELECT count(*) FROM mdm_profile_issuance_receipts)=1 AND (SELECT count(*) FROM mdm_commands WHERE request_type='EraseDevice')=1 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow) AND position(convert_to('MDMProfileData','UTF8') in c.raw_payload)=0`, id).Scan(&challenge, &profileHash); err != nil {
		t.Fatalf("single sealed issuance: %v", err)
	}
	resp, err := predecessor.DoReportResultsAndFetchNext(ctx, bytes.NewReader(encodeOperatorReturn(t, map[string]any{"Status": "Idle", "UDID": operatorReturnDevice})))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var delivered struct {
		Command struct {
			ReturnToService struct {
				Enabled                                         bool
				WiFiProfileData, MDMProfileData, BootstrapToken []byte
				ShouldRetryEnrollment                           bool
			}
		}
	}
	if err != nil || resp.StatusCode != http.StatusOK || plist.Unmarshal(raw, &delivered) != nil {
		t.Fatal("signed profile delivery failed")
	}
	r := delivered.Command.ReturnToService
	hash := sha256.Sum256(r.MDMProfileData)
	if !r.Enabled || !bytes.Equal(r.WiFiProfileData, wifi) || !bytes.Equal(hash[:], profileHash) || r.BootstrapToken != nil || r.ShouldRetryEnrollment {
		t.Fatal("wrong return material")
	}
	authority := f.routes.SCEP.(*mdmSCEPHandler).authority
	chain := []*x509.Certificate{authority.Certificate, authority.Root}
	cms, err := pkcs7.Parse(r.MDMProfileData)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: r.MDMProfileData, Payload: cms.Content}, chain, time.Now()) || bytes.Contains(cms.Content, []byte("com.apple.mdm.bootstraptoken")) {
		t.Fatal("expected a verified profile without bootstrap capability")
	}
	defer clear(cms.Content)
	nonce, identity := hostRenewalFixtureProfileIdentity(t, cms.Content)
	bound := sha256.Sum256([]byte(nonce))
	if !bytes.Equal(bound[:], challenge) {
		t.Fatal("profile did not contain the approved challenge")
	}
	cert, private := redeemMountedHostChallenge(t, f.server.Client(), f.server.URL+"/mdm/v1/scep", chain, nonce, identity)
	digest := sha256.Sum256(cert.Raw)
	successor := operatorReturnTransport(f, cert, private)
	other, otherKey := runtimeUserTokenSigner(t)
	f.seedUserTokenIdentity(ctx, t, other, "")
	check := func(tr *protocol.Transport, kind, device string, want bool) {
		t.Helper()
		m := map[string]any{"MessageType": kind, "Topic": runtimeADEPushTopic, "UDID": device}
		switch kind {
		case "Authenticate":
			m["SerialNumber"] = operatorReturnSerial
			m["ProductName"] = operatorReturnModel
			m["OSVersion"] = operatorReturnOS
		case "TokenUpdate":
			m["PushMagic"] = "synthetic"
			m["Token"] = []byte{4, 5, 6}
		case "SetBootstrapToken":
			m["BootstrapToken"] = []byte{1, 2, 3}
		}
		response, e := tr.DoCheckIn(ctx, bytes.NewReader(encodeOperatorReturn(t, m)))
		if e != nil {
			t.Fatal(e)
		}
		_ = response.Body.Close()
		if (response.StatusCode == http.StatusOK) != want {
			t.Fatalf("%s status=%d want success=%t", kind, response.StatusCode, want)
		}
	}
	check(operatorReturnTransport(f, other, otherKey), "Authenticate", operatorReturnDevice, false)
	check(successor, "Authenticate", "different-channel", false)
	if scenario == "expired" || scenario == "stale" {
		if scenario == "stale" {
			exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, operatorReturnDevice)
		} else {
			exec(`UPDATE mdm_rts_successor_handoffs SET state='expired',terminal_at=clock_timestamp(),expires_at=clock_timestamp() WHERE predecessor_enrolment_id=$1`, id)
		}
		check(successor, "Authenticate", operatorReturnDevice, false)
		var untouched bool
		if err := f.pool.QueryRow(ctx, `SELECT h.profile_auth_generation IS NULL AND h.successor_certificate_sha256 IS NULL AND b.state='active' FROM mdm_rts_successor_handoffs h JOIN mdm_ade_enrolment_bridges b ON b.challenge_sha256=h.predecessor_ade_challenge_sha256 WHERE h.predecessor_enrolment_id=$1`, id).Scan(&untouched); err != nil || !untouched {
			t.Fatalf("refusal advanced the handoff: %v", err)
		}
		return
	}
	check(successor, "Authenticate", operatorReturnDevice, true)
	check(successor, "Authenticate", operatorReturnDevice, false)
	check(successor, "TokenUpdate", operatorReturnDevice, true)
	check(successor, "SetBootstrapToken", operatorReturnDevice, false)
	check(successor, "Authenticate", operatorReturnDevice, false)
	var ok bool
	if err := f.pool.QueryRow(ctx, `SELECT h.state='completed' AND h.successor_certificate_sha256=$2 AND h.profile_auth_generation=d.authentication_generation AND h.successor_authentication_generation=h.profile_auth_generation AND d.authentication_generation<>h.predecessor_authentication_generation AND e.enabled AND NOT e.ade AND NOT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE state='active') AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE token_kind='bootstrap') FROM mdm_rts_successor_handoffs h JOIN mdm_devices d USING(device_channel_id) JOIN mdm_enrolments e ON e.id=h.predecessor_enrolment_id WHERE e.id=$1`, id, digest[:]).Scan(&ok); err != nil || !ok {
		t.Fatalf("successor or escrow state mismatch: %v", err)
	}
}
