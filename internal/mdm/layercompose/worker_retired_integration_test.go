package layercompose

import (
	"context"
	"testing"
)

// A retired enrolment keeps its composition head, often with work still due.
// The composer refuses it, so selecting it can only fail again for ever (#4598).
func TestLayerWorkerDoesNotSelectARetiredEnrolment(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	retired := layerEnrolment(t, h)
	layerEnrolment(t, h) // the active one
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	owner := layerSession(t, h, "owner").UserID
	if _, err := h.MigrationPool().Exec(ctx, `WITH receipt AS (INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 SELECT gen_random_uuid(),sha256(id::text::bytea),$2,sha256(id::text::bytea),id,device_channel_id,clock_timestamp(),1,1,1,0 FROM mdm_enrolments WHERE id=$1 RETURNING id,device_channel_id)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) SELECT device_channel_id,id,clock_timestamp() FROM receipt`, retired, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true,enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, retired); err != nil {
		t.Fatal(err)
	}
	selected, err := worker.TickEvaluations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if selected != 1 {
		t.Fatalf("selected %d enrolments, want only the active one", selected)
	}
	var untouched bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq>evaluated_seq AND retry_after IS NULL FROM mdm_layer_device_state WHERE enrolment_id=$1`, retired).Scan(&untouched); err != nil {
		t.Fatal(err)
	}
	if !untouched {
		t.Fatal("the retired enrolment was attempted")
	}
}
