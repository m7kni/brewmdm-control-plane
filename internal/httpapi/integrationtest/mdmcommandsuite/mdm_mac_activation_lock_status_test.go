package mdmcommandsuite

import (
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestMDMActivationLockGETReportsPersistedMacState(t *testing.T) {
	t.Parallel()
	// The same fleet.read endpoint and session as the console, with no Apple client.
	f := newActivationLockFixture(t, "auditor", false)
	const serial, server, adeServer = "SYNTHETIC-MAC-LOCK", "fixture-business-server", "fixture-ade-server"
	const orgID = "fixture-lock-org-device"
	observed := time.Date(2026, time.October, 14, 9, 12, 0, 0, time.UTC)
	f.exec(t, `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='27.0',authentication_generation=$2,serial_number=$3 WHERE device_channel_id=$1`, f.device, uuid.New(), serial)

	// Seed the ADE activation projection without replaying the separate
	// certificate enrolment flow, as in the Apple Business sync fixtures.
	ctx := t.Context()
	tx, err := f.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	challenge := sha256.Sum256([]byte("synthetic route ADE challenge"))
	signer := sha256.Sum256([]byte("synthetic route ADE signer"))
	seed(`SET LOCAL session_replication_role = replica`)
	seed(`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,now()+interval '1 day','synthetic hint',$2,'Synthetic ADE server')`, uuid.New().String(), adeServer)
	seed(`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
VALUES($1,$2,'postgres:mdm-ade-token',$3,'SYNTHETICPROFILE',$4,$5,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$6,$6,$6,'{}'::jsonb,8191,now(),now()+interval '15 minutes')`, challenge[:], adeServer, uuid.New(), serial, f.device, signer[:])
	seed(`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
VALUES($1,$2,$3,$4,1,'active',$5,$5,$4,$6,now())`, challenge[:], adeServer, serial, f.device, signer[:], activationLockEnrolment)
	seed(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, activationLockEnrolment)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	setting := runtimesettings.AppleBusinessBinding.Key()
	f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
SELECT $1,to_jsonb($2::text),1,user_id,id,now() FROM sessions WHERE user_id=$3`, setting, server+"@fixture-version", f.user)
	f.exec(t, `INSERT INTO apple_business_sync_state(pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at)
VALUES(1,1,$1,$2,1,$1)`, observed, server)
	f.exec(t, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at,activation_lock_locked,activation_lock_type,detail_observed_at,detail_attempted_at)
VALUES($1,$2,'Mac',$3,1,$3,$4,1,$3,true,'MDM',$3,$3)`, orgID, serial, observed, server)

	assertState := func(state string, reported bool) {
		t.Helper()
		response := f.status(t)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET status=%d cache=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if string(body["activationLockEnabled"]) != "null" || string(body["activationLockObservedAt"]) != "null" {
			t.Fatalf("Mac returned a DeviceInformation report: %s", response.Body)
		}
		var got map[string]any
		if err := json.Unmarshal(body["macObservation"], &got); err != nil {
			t.Fatalf("missing Mac observation: %s (%v)", response.Body, err)
		}
		want := map[string]any{"state": state, "source": nil, "observedAt": nil}
		if reported {
			want["source"], want["observedAt"] = "apple-business", observed.Format(time.RFC3339)
		}
		if !maps.Equal(got, want) {
			t.Fatalf("Mac observation = %v, want %v", got, want)
		}
		for _, field := range []string{orgID, serial, server, adeServer, "bypassCode", "lockType"} {
			if strings.Contains(response.Body.String(), field) {
				t.Fatalf("GET exposed private fixture data: %s", response.Body)
			}
		}
	}
	assertState("locked", true)
	f.exec(t, `UPDATE apple_business_org_devices SET activation_lock_locked=false,activation_lock_type='NONE' WHERE org_device_id=$1`, orgID)
	assertState("unlocked", true)

	f.exec(t, `UPDATE runtime_settings SET value=to_jsonb('fixture-other-server@fixture-version'::text) WHERE key=$1`, setting)
	assertState("unknown", false)
	f.exec(t, `UPDATE runtime_settings SET value=to_jsonb($2::text) WHERE key=$1`, setting, server+"@fixture-version")
	f.exec(t, `UPDATE apple_business_sync_state SET pass_generation=2,linkage_complete_generation=2 WHERE singleton`)
	assertState("unknown", false) // The previous linkage no longer proves the device belongs to this service.
	f.exec(t, `UPDATE apple_business_org_devices SET linked_generation=2 WHERE org_device_id=$1`, orgID)
	assertState("unlocked", true)

	f.exec(t, `UPDATE apple_business_org_devices SET activation_lock_locked=NULL,activation_lock_type=NULL,detail_observed_at=NULL WHERE org_device_id=$1`, orgID)
	assertState("unknown", false)
	f.exec(t, `UPDATE apple_business_org_devices SET activation_lock_locked=false,activation_lock_type='NONE',detail_observed_at=$2 WHERE org_device_id=$1`, orgID, observed)
	f.exec(t, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, activationLockEnrolment)
	assertState("unsupported", false)
	f.exec(t, `UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, activationLockEnrolment)
	assertState("unknown", false)
	f.exec(t, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, activationLockEnrolment)
	assertState("unlocked", true)
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, f.device, uuid.New())
	assertState("unknown", false) // Authenticate invalidates the projected ADE eligibility.
}
