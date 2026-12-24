package layercompose

import (
	"context"
	"testing"
)

func TestLayerUnavailableTargetStoresCorrelationSnapshotAndSettlesDirtyHead(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('enrolment',$1)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, e); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var status string
	var dirty, evaluated int64
	var correlationStatus *string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,dirty_seq,evaluated_seq,correlation_status FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &dirty, &evaluated, &correlationStatus); err != nil {
		t.Fatal(err)
	}
	if status != "target-unavailable" || dirty != evaluated || correlationStatus != nil {
		t.Fatalf("early outcome status=%s dirty=%d evaluated=%d correlation=%v", status, dirty, evaluated, correlationStatus)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	var nextDirty int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&nextDirty); err != nil {
		t.Fatal(err)
	}
	if nextDirty != dirty {
		t.Fatalf("unchanged correlation re-dirtied unavailable target %d -> %d", dirty, nextDirty)
	}
}
