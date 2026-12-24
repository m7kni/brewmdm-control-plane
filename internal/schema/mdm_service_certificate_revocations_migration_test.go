package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The service-certificate revocation step (fragment 1094) starts at the exact
// prior schema, adds the append-only revocation table and the recorded
// issuer_fault of a failed delivery, and wraps the central audit_events
// constraints for the one revocation-recorded fact. The step is found by
// content, not id, so a renumbering at composition does not change what this
// proves.
func TestMDMServiceCertificateRevocationsMigration(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_service_certificate_revocations")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no service-certificate revocation migration step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest || bytes.Contains(prior.SQL, []byte("mdm_service_certificate_revocations")) {
		t.Fatal("revocation step predecessor is not the exact prior schema")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()

	// A delivery that existed before the step keeps its outcome and reads
	// issuer_fault false.
	userID, configuration, challenge, enrolment := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, userID)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('mac-channel','macos','Mac','macOS','15.0')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,'mac-channel','mac-channel','device',true,1,'topic','magic','aa')`, enrolment)
	exec(`INSERT INTO mdm_service_certificate_challenges(id,dek_generation,aad_version,nonce,ciphertext,tag,created_by_user_id,created_at) VALUES($1,1,1,$2,$3,$4,$5,clock_timestamp())`, challenge, make([]byte, 12), []byte{1}, make([]byte, 16), userID)
	exec(`INSERT INTO mdm_service_certificate_configurations(id,slug,created_by_user_id,created_at) VALUES($1,'lab-network',$2,clock_timestamp())`, configuration, userID)
	exec(`INSERT INTO mdm_service_certificate_revisions(configuration_id,revision,challenge_id,settings,created_by_user_id,created_at) VALUES($1,1,$2,'{"displayName":"x"}',$3,clock_timestamp())`, configuration, challenge, userID)
	exec(`INSERT INTO mdm_service_certificate_deliveries(id,configuration_id,revision,enrolment_id,generation,reason,queue_id,command_uuid,requested_by_user_id,created_at,outcome,outcome_at) VALUES($1,$2,1,$3,1,'install',$4,$5,$6,clock_timestamp(),'installed',clock_timestamp())`, uuid.New(), configuration, enrolment, uuid.New(), uuid.NewString(), userID)

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	var fault bool
	if err := pool.QueryRow(ctx, `SELECT issuer_fault FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1`, enrolment).Scan(&fault); err != nil || fault {
		t.Fatalf("existing delivery issuer_fault = %v, %v", fault, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_service_certificate_deliveries SET issuer_fault=true WHERE enrolment_id=$1`, enrolment); err == nil {
		t.Fatal("issuer_fault accepted on an installed delivery")
	}

	// One revocation per installed generation, naming an existing delivery.
	exec(`INSERT INTO mdm_service_certificate_revocations(id,configuration_id,enrolment_id,generation,recorded_by_user_id,recorded_at) VALUES($1,$2,$3,1,$4,clock_timestamp())`, uuid.New(), configuration, enrolment, userID)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_service_certificate_revocations(id,configuration_id,enrolment_id,generation,recorded_by_user_id,recorded_at) VALUES($1,$2,$3,1,$4,clock_timestamp())`, uuid.New(), configuration, enrolment, userID); err == nil {
		t.Fatal("second revocation of one generation accepted")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_service_certificate_revocations(id,configuration_id,enrolment_id,generation,recorded_by_user_id,recorded_at) VALUES($1,$2,$3,2,$4,clock_timestamp())`, uuid.New(), configuration, enrolment, userID); err == nil {
		t.Fatal("revocation of a generation that was never delivered accepted")
	}

	revoked := `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"enrolmentId":"` + enrolment.String() + `","generation":1}`
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ('mdm.service-certificate.revocation-recorded', $1, clock_timestamp(), $2::jsonb)`, userID, revoked); err != nil {
		t.Fatalf("revocation-recorded fact refused: %v", err)
	}
	for name, data := range map[string]string{
		"serial":        `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"enrolmentId":"` + enrolment.String() + `","generation":1,"serial":"x"}`,
		"no generation": `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"enrolmentId":"` + enrolment.String() + `"}`,
		"bad enrolment": `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"enrolmentId":"x","generation":1}`,
		"zero":          `{"schemaVersion":1,"configurationId":"` + configuration.String() + `","revision":1,"enrolmentId":"` + enrolment.String() + `","generation":0}`,
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, occurred_at, data) VALUES ('mdm.service-certificate.revocation-recorded', $1, clock_timestamp(), $2::jsonb)`, userID, data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at, data) VALUES ('mdm.service-certificate.revocation-recorded', clock_timestamp(), $1::jsonb)`, revoked); err == nil {
		t.Fatal("revocation fact without an actor accepted")
	}

	var selectOK, insertOK, updateOK, deleteOK, publicOK, faultUpdate bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app','mdm_service_certificate_revocations','SELECT'), has_table_privilege('brewmdm_app','mdm_service_certificate_revocations','INSERT'), has_table_privilege('brewmdm_app','mdm_service_certificate_revocations','UPDATE'), has_table_privilege('brewmdm_app','mdm_service_certificate_revocations','DELETE'), has_table_privilege('public','mdm_service_certificate_revocations','SELECT'), has_column_privilege('brewmdm_app','mdm_service_certificate_deliveries','issuer_fault','UPDATE')`).Scan(&selectOK, &insertOK, &updateOK, &deleteOK, &publicOK, &faultUpdate); err != nil {
		t.Fatal(err)
	}
	if !selectOK || !insertOK || updateOK || deleteOK || publicOK || !faultUpdate {
		t.Fatalf("privileges select=%v insert=%v update=%v delete=%v public=%v issuer_fault update=%v", selectOK, insertOK, updateOK, deleteOK, publicOK, faultUpdate)
	}
}
