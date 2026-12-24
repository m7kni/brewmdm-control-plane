package obs_test

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestMDMLayerMetricsExposeCommittedOutcomesAndDatabaseGauge(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = provider.Shutdown(context.Background()) }()
	metrics, err := obs.NewMDMLayerMetrics(provider, func(context.Context) (obs.MDMLayerSnapshot, error) {
		return obs.MDMLayerSnapshot{Live: 2, CarriedForward: 1, None: 3, OldestWithheldRevocationSeconds: 42}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = metrics.Close() }()
	metrics.RecordCommitted(context.Background(), "conflict", 1, []string{"adoption-refused"})
	var captured metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &captured); err != nil {
		t.Fatal(err)
	}
	sums := map[string]int64{}
	gauges := map[string]int64{}
	ages := map[string]float64{}
	units := map[string]string{}
	for _, scope := range captured.ScopeMetrics {
		for _, item := range scope.Metrics {
			units[item.Name] = item.Unit
			switch data := item.Data.(type) {
			case metricdata.Sum[int64]:
				for _, point := range data.DataPoints {
					sums[item.Name] += point.Value
				}
			case metricdata.Gauge[int64]:
				for _, point := range data.DataPoints {
					gauges[item.Name] += point.Value
				}
			case metricdata.Gauge[float64]:
				for _, point := range data.DataPoints {
					ages[item.Name] = point.Value
				}
			}
		}
	}
	for _, name := range []string{"brewmdm.mdm.layer.evaluations", "brewmdm.mdm.layer.withheld.revocations", "brewmdm.mdm.layer.unit.rejections"} {
		if sums[name] != 1 {
			t.Fatalf("%s sum=%d, want 1", name, sums[name])
		}
	}
	if gauges["brewmdm.mdm.layer.targeting.heads"] != 6 {
		t.Fatalf("database head gauge=%d, want 6", gauges["brewmdm.mdm.layer.targeting.heads"])
	}
	if ages["brewmdm.mdm.layer.withheld.revocation.oldest.age"] != 42 {
		t.Fatalf("withheld age=%v, want 42", ages["brewmdm.mdm.layer.withheld.revocation.oldest.age"])
	}
	for name, unit := range map[string]string{
		"brewmdm.mdm.layer.evaluations":                    "{evaluation}",
		"brewmdm.mdm.layer.withheld.revocations":           "{revocation}",
		"brewmdm.mdm.layer.unit.rejections":                "{rejection}",
		"brewmdm.mdm.layer.targeting.heads":                "{head}",
		"brewmdm.mdm.layer.withheld.revocation.oldest.age": "s",
	} {
		if units[name] != unit {
			t.Errorf("%s unit=%q, want %q", name, units[name], unit)
		}
	}
}
