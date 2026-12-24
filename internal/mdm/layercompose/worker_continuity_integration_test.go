package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// A pending evaluation reads the latest enrolment/device state. Expanding its
// head again before that evaluation settles only manufactures dirty work.
func TestExpandDoesNotRedirtyUnsettledHeadForTimestampMismatch(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET updated_at=clock_timestamp()+interval '1 minute' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	var before, evaluated int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq,evaluated_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&before, &evaluated); err != nil {
		t.Fatal(err)
	}
	if before <= evaluated {
		t.Fatalf("expected a pending evaluation: dirty=%d evaluated=%d", before, evaluated)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	var after int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("unsettled head redirtied from %d to %d without a new trigger", before, after)
	}
}

func TestLayerWorkerDefersBrokenEnrolmentAndContinuesHealthyOne(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	broken := layerEnrolment(t, h)
	healthy := layerEnrolment(t, h)
	session := layerSession(t, h, "admin")
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: broken, DisplayName: "profile", ProfileRaw: q4Profile()}, "worker-broken-enrolment"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: healthy, DisplayName: "absence", AbsentKeys: []string{"opaque/profile/com.example.none"}}, "worker-healthy-enrolment"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var retry bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status FROM mdm_layer_device_state WHERE enrolment_id=$1`, healthy).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT retry_after>clock_timestamp() FROM mdm_layer_device_state WHERE enrolment_id=$1`, broken).Scan(&retry); err != nil {
		t.Fatal(err)
	}
	if status != "selected" || !retry {
		t.Fatalf("head-of-line error blocked other enrolment: healthy=%s broken-backoff=%t", status, retry)
	}
}
