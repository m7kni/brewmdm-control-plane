package layercompose

import (
	"context"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestLayerWorkerConfiguredProviderCollectsAndCloses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := layerHarness(t)
	enrolment := layerEnrolment(t, h)
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = provider.Shutdown(ctx) }()
	worker := NewWorkerWithMeterProvider(h.ApplicationPool(), nil, nil, nil, provider)
	if worker == nil {
		t.Fatal("worker unavailable")
	}
	defer func() { _ = worker.Close() }()
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var status, targeting string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT evaluation.status,head.targeting FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, enrolment).Scan(&status, &targeting); err != nil {
		t.Fatal(err)
	}
	var captured metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &captured); err != nil {
		t.Fatal(err)
	}
	var outcome, heads int64
	var ageObserved bool
	for _, scope := range captured.ScopeMetrics {
		for _, item := range scope.Metrics {
			switch item.Name {
			case "brewmdm.mdm.layer.evaluations":
				for _, point := range item.Data.(metricdata.Sum[int64]).DataPoints {
					value, ok := point.Attributes.Value("status")
					if ok && value.AsString() == status {
						outcome += point.Value
					}
				}
			case "brewmdm.mdm.layer.targeting.heads":
				for _, point := range item.Data.(metricdata.Gauge[int64]).DataPoints {
					value, ok := point.Attributes.Value("targeting")
					if ok && value.AsString() == targeting {
						heads += point.Value
					}
				}
			case "brewmdm.mdm.layer.withheld.revocation.oldest.age":
				points := item.Data.(metricdata.Gauge[float64]).DataPoints
				ageObserved = len(points) == 1 && points[0].Value == 0
			}
		}
	}
	if outcome != 1 || heads != 1 || !ageObserved {
		t.Fatalf("configured reader: committed outcomes=%d, database heads=%d, zero withheld age observed=%t; want 1, 1, true", outcome, heads, ageObserved)
	}
	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	captured = metricdata.ResourceMetrics{}
	if err := reader.Collect(ctx, &captured); err != nil {
		t.Fatal(err)
	}
	for _, scope := range captured.ScopeMetrics {
		for _, item := range scope.Metrics {
			if item.Name == "brewmdm.mdm.layer.targeting.heads" || item.Name == "brewmdm.mdm.layer.withheld.revocation.oldest.age" {
				t.Fatalf("callback still active after worker close: %s", item.Name)
			}
		}
	}
}
