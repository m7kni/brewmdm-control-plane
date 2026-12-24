package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerRouteFlipIsRecomposedNotReselectedByDirectReconciler(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, e, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	layerCapabilityReport(ctx, t, h, e)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	if _, err := a.Create(ctx, layerSession(t, h, "admin"), AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "layer-route-flip-profile"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0',updated_at=clock_timestamp() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if err := delivery.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var route string
	var generation int64
	var triggerCount int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT assignment.desired_route,assignment.generation,(SELECT count(*) FROM mdm_layer_triggers WHERE kind='route' AND enrolment_id=$1) FROM mdm_profile_assignments assignment WHERE assignment.enrolment_id=$1`, e).Scan(&route, &generation, &triggerCount); err != nil {
		t.Fatal(err)
	}
	if route != "imperative" || generation != 1 || triggerCount != 1 {
		t.Fatalf("direct reconciler illegally changed layer route=%s generation=%d trigger=%d", route, generation, triggerCount)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT desired_route,generation FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&route, &generation); err != nil {
		t.Fatal(err)
	}
	if route != "declarative" || generation != 2 {
		t.Fatalf("composer did not own route flip: route=%s generation=%d", route, generation)
	}
}
