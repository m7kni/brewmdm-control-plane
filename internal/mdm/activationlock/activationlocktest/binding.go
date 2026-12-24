// Package activationlocktest seeds what an organisation-linked Activation Lock
// request needs, for the tests of the service and of its routes.
package activationlocktest

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// SeedServerBinding makes an enrolment an ADE iPhone that Apple Business lists
// under businessServer, with a stored ADE credential.
func SeedServerBinding(t *testing.T, h *testdb.Harness, enrolment uuid.UUID, channel string, credential uuid.UUID, serial, businessServer, adeServer, orgDevice string) {
	t.Helper()
	ctx := t.Context()
	admin := h.AdminPool()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,1,$2,$3,$4)`, credential, make([]byte, 12), []byte{7}, make([]byte, 16))
	// Seed the ADE activation projection without replaying certificate
	// enrolment, as the Apple Business correlation fixtures do.
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	challenge := sha256.Sum256([]byte("synthetic server code ADE challenge"))
	signer := sha256.Sum256([]byte("synthetic server code ADE signer"))
	seed(`SET LOCAL session_replication_role = replica`)
	seed(`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,now()+interval '1 day','synthetic hint',$2,'Synthetic ADE server')`, credential.String(), adeServer)
	seed(`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
VALUES($1,$2,'postgres:mdm-ade-token',$3,'SYNTHETICPROFILE',$4,$5,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$6,$6,$6,'{}'::jsonb,8191,now(),now()+interval '15 minutes')`, challenge[:], adeServer, credential, serial, channel, signer[:])
	seed(`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
VALUES($1,$2,$3,$4,1,'active',$5,$5,$4,$6,now())`, challenge[:], adeServer, serial, channel, signer[:], enrolment)
	seed(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO apple_business_sync_state(pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at)
VALUES(1,1,now(),$1,1,now())`, businessServer)
	exec(`INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at)
VALUES($1,$2,'iPhone',now(),1,now(),$3,1,now())`, orgDevice, serial, businessServer)
}
