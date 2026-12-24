package filevault

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCurrentVerdictReadsEffectFactsConfirmationAndCapacityLatch(t *testing.T) {
	t.Parallel()
	f := newRepairFixture(t)
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	f.first("ABCD-EFGH-IJKL-MNOP-QRST-UVWX")
	id := uuid.New()
	assignment := uuid.New()
	doc := uuid.New()
	raw := []byte("synthetic profile")
	digest := sha256.Sum256(raw)
	_, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.filevault',$2,'FileVault', $3,$4,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],'editor_filevault')`, id, uuid.New(), raw, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.filevault',$3,$3,true,'imperative','imperative','imperative_below_product_floor',$4,1,'effective')`, assignment, f.enrolment, id, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'com.example.filevault',$4,$5,'filevault')`, doc, f.enrolment, assignment, uuid.New(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	revision := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, doc, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, doc, revision); err != nil {
		t.Fatal(err)
	}
	command := f.command("SecurityInfo")
	for _, path := range []string{"SecurityInfo/SecurityInfo/FDE_Enabled", "SecurityInfo/SecurityInfo/FDE_HasPersonalRecoveryKey"} {
		_, err = f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'SecurityInfo',$3,'true'::jsonb,clock_timestamp())`, f.enrolment, command, path)
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	verdict, err := ReadVerdict(f.ctx, f.h.ApplicationPool(), f.device, now)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.State != "escrowed_verified" || !verdict.Recoverable {
		t.Fatalf("confirmed current: %+v", verdict)
	}
	t.Run("open_anomaly", func(t *testing.T) {
		// Change only the anomaly marker. The existing confirmation remains
		// evidence of what was observed, not that recovery is verified now.
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if _, err := tx.Exec(f.ctx, `UPDATE mdm_filevault_status SET anomaly_open=true WHERE device_channel_id=$1`, f.device); err != nil {
			t.Fatal(err)
		}
		got, err := ReadVerdict(f.ctx, tx, f.device, now)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "escrowed_verified" || !got.AnomalyOpen || got.Recoverable {
			t.Fatalf("open anomaly must not report verified recoverability: state=%s anomaly=%t recoverable=%t", got.State, got.AnomalyOpen, got.Recoverable)
		}
	})
	_, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_filevault_status SET last_capacity_rejection_at=$2 WHERE device_channel_id=$1`, f.device, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	verdict, err = ReadVerdict(f.ctx, f.h.ApplicationPool(), f.device, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if verdict.State != "escrow_unusable" || verdict.Recoverable {
		t.Fatalf("capacity latch restored key incorrectly: %+v", verdict)
	}
}
