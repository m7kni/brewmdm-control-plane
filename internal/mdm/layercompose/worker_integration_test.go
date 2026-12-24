package layercompose

import (
	"context"
	"testing"
)

// The runtime brake must preserve pending work; resuming must drain it rather
// than silently discarding assignments authored while paused.
func TestLayerWorkerPausePreservesDirtyTrigger(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('enrolment',$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_control SET composer_paused=true,reason='test',changed_at=clock_timestamp(),changed_by_user_id=$1`, layerSession(t, h, "owner").UserID); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	var pending, heads int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_layer_triggers),(SELECT count(*) FROM mdm_layer_device_state)`).Scan(&pending, &heads); err != nil {
		t.Fatal(err)
	}
	if pending != 1 || heads != 0 {
		t.Fatalf("paused worker consumed trigger: %d pending, %d heads", pending, heads)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_control SET composer_paused=false,reason=NULL,changed_by_user_id=NULL`); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	var dirty int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if dirty < 1 {
		t.Fatalf("missing dirty sequence: %d", dirty)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_triggers`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("trigger not consumed: %d", pending)
	}
}
