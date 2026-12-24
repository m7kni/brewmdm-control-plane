package filevault

import (
	"crypto/sha256"
	"fmt"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"testing"
	"time"
)

// This database-boundary fixture constructs an accepted singleton and receipt.
// The real save/composer/queue/observer chain is separately exercised by the
// FileVault identity test in layercompose; this is not device-recorded evidence.
type policyFixture struct{ assignment, profile, source, document, layer, evaluation uuid.UUID }

func seedSelectedFileVaultPolicy(t *testing.T, f *repairFixture) policyFixture {
	t.Helper()
	p := policyFixture{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	session, revision, receipt := uuid.New(), uuid.New(), uuid.New()
	token := sha256.Sum256([]byte(session.String()))
	csrf := sha256.Sum256([]byte("csrf:" + session.String()))
	authority := sha256.Sum256([]byte(fmt.Sprintf("brewmdm.layer-unit-authority.v1\x00%s:1\n", p.layer)))
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, session, f.owner, token[:], csrf[:])
	testdb.SignIn(f.ctx, t, tx, session)
	for _, row := range []struct {
		id     uuid.UUID
		source string
	}{{p.source, "editor_filevault"}, {p.profile, "layer_compiled"}} {
		raw := []byte("constructed-profile:" + row.id.String())
		digest := sha256.Sum256(raw)
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.filevault',$2,'FileVault',$3,$4,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],$5)`, row.id, uuid.New(), raw, digest[:], row.source)
	}
	exec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'FileVault',1,$3,clock_timestamp())`, p.layer, f.enrolment, f.owner)
	exec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, p.layer, p.source, f.owner, session, token[:])
	exec(`INSERT INTO mdm_profile_documents(id,enrolment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'com.example.filevault',$4,$5,'filevault')`, p.document, f.enrolment, p.layer, uuid.New(), uuid.New())
	exec(`INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, p.document, p.source)
	exec(`UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, p.document, revision)
	exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,generation,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,1,'selected','none','filevault.v1',1,0,'[]','[]','{}',clock_timestamp())`, p.evaluation, f.enrolment)
	exec(`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,status) VALUES($1,1,$2,$2,'selected')`, f.enrolment, p.evaluation)
	exec(`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,targeting,compile_unit) VALUES($1,1,'filevault','present','{}',$2,1,'profile','device',$3,'live','opaque:com.example.filevault')`, f.enrolment, p.layer, f.enrolment.String())
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation) VALUES($1,$2,'com.example.filevault',$3,$3,true,'imperative','imperative','imperative_below_product_floor',$4,1,'effective','layer',1)`, p.assignment, f.enrolment, p.profile, token[:])
	exec(`INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,desired_profile_id,desired_present,authorised_profile_set_digest,layer_evaluation_id) VALUES($1,$2,$2,$3,1,NULL,NULL,'layer_composition',$4,true,$5,$6)`, receipt, authority[:], p.assignment, p.profile, authority[:], p.evaluation)
	exec(`UPDATE mdm_profile_assignments SET authority_receipt_id=$2 WHERE id=$1`, p.assignment, receipt)
	exec(`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id) VALUES($1,'opaque:com.example.filevault',$2,1,1,$3,$4)`, f.enrolment, p.assignment, authority[:], p.profile)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSelectedLayerVerdictRetainsAcceptedAuthorityAndRefusesStaleMaterial(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	p := seedSelectedFileVaultPolicy(t, f)
	check := func(want string) {
		t.Helper()
		got, err := ReadVerdict(f.ctx, f.h.ApplicationPool(), f.device, time.Now().UTC())
		if err != nil || got.State != want || got.Recoverable {
			t.Fatalf("want=%s got=%+v err=%v", want, got, err)
		}
	}
	check("enablement_deferred")
	rejected := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,2,'rejected-compile-invalid','none','filevault.v1',1,'[]','[]','{}',clock_timestamp())`, rejected, f.enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_layer_device_state SET latest_evaluation_id=$2,status='rejected-compile-invalid' WHERE enrolment_id=$1`, f.enrolment, rejected); err != nil {
		t.Fatal(err)
	}
	check("enablement_deferred")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=$2 WHERE id=$1`, p.assignment, p.source); err != nil {
		t.Fatal(err)
	}
	check("profile_pending")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=$2 WHERE id=$1`, p.assignment, p.profile); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE mdm_layer_generation_entries SET desired='absent',value=NULL,compile_unit=NULL WHERE enrolment_id=$1 AND generation=1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	// A tombstone not supported by its accepted source is not exclusion.
	check("not_targeted")
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE mdm_layer_assignment_revisions SET profile_id=NULL,absent_keys=ARRAY['filevault']::text[] WHERE assignment_id=$1 AND revision=1`, p.layer); err != nil {
		t.Fatal(err)
	}
	check("excluded_by_policy")
}

func TestPersistedVerdictDoesNotTreatCustodyAloneAsRecoverable(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	result, err := ReadVerdict(f.ctx, f.h.ApplicationPool(), f.device, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if result.State != "not_targeted" || result.Recoverable {
		t.Fatalf("unassigned key marked recoverable: %+v", result)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_filevault_status SET anomaly_open=true,revealed_since_rotation=true WHERE device_channel_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	result, err = ReadVerdict(f.ctx, f.h.ApplicationPool(), f.device, time.Now().UTC())
	if err != nil || result.State != "not_targeted" || result.Recoverable || !result.AnomalyOpen || !result.RevealedSinceRotation {
		t.Fatalf("retained custody flags lost without current enrolment: %+v err=%v", result, err)
	}
}
