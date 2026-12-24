package obs

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// MDMLayerSnapshot is a database-derived view, not a sum of process-local
// evaluations. Restarts therefore cannot reset the oldest withheld grant age.
type MDMLayerSnapshot struct {
	Live, CarriedForward, None      int64
	OldestWithheldRevocationSeconds float64
}

type MDMLayerMetrics struct {
	outcomes     metric.Int64Counter
	withheld     metric.Int64Counter
	rejected     metric.Int64Counter
	registration metric.Registration
}

func NewMDMLayerMetrics(provider metric.MeterProvider, snapshot func(context.Context) (MDMLayerSnapshot, error)) (*MDMLayerMetrics, error) {
	if provider == nil || snapshot == nil {
		return nil, errors.New("MDM layer metrics dependencies unavailable")
	}
	meter := provider.Meter("github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose")
	outcomes, err := meter.Int64Counter("brewmdm.mdm.layer.evaluations", metric.WithUnit("{evaluation}"))
	if err != nil {
		return nil, err
	}
	withheld, err := meter.Int64Counter("brewmdm.mdm.layer.withheld.revocations", metric.WithUnit("{revocation}"))
	if err != nil {
		return nil, err
	}
	rejected, err := meter.Int64Counter("brewmdm.mdm.layer.unit.rejections", metric.WithUnit("{rejection}"))
	if err != nil {
		return nil, err
	}
	targeting, err := meter.Int64ObservableGauge("brewmdm.mdm.layer.targeting.heads", metric.WithUnit("{head}"))
	if err != nil {
		return nil, err
	}
	oldest, err := meter.Float64ObservableGauge("brewmdm.mdm.layer.withheld.revocation.oldest.age", metric.WithUnit("s"))
	if err != nil {
		return nil, err
	}
	registration, err := meter.RegisterCallback(func(ctx context.Context, observer metric.Observer) error {
		state, err := snapshot(ctx)
		if err != nil {
			return err
		}
		observer.ObserveInt64(targeting, state.Live, metric.WithAttributes(attribute.String("targeting", "live")))
		observer.ObserveInt64(targeting, state.CarriedForward, metric.WithAttributes(attribute.String("targeting", "carried-forward")))
		observer.ObserveInt64(targeting, state.None, metric.WithAttributes(attribute.String("targeting", "none")))
		observer.ObserveFloat64(oldest, state.OldestWithheldRevocationSeconds)
		return nil
	}, targeting, oldest)
	if err != nil {
		return nil, err
	}
	return &MDMLayerMetrics{outcomes: outcomes, withheld: withheld, rejected: rejected, registration: registration}, nil
}

func (metrics *MDMLayerMetrics) RecordCommitted(ctx context.Context, status string, withheldRevocations int64, rejectionReasons []string) {
	if metrics == nil || status == "" {
		return
	}
	metrics.outcomes.Add(ctx, 1, metric.WithAttributes(attribute.String("status", status)))
	if withheldRevocations > 0 {
		metrics.withheld.Add(ctx, withheldRevocations)
	}
	for _, reason := range rejectionReasons {
		if reason != "" {
			metrics.rejected.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
		}
	}
}
func (metrics *MDMLayerMetrics) Close() error {
	if metrics == nil || metrics.registration == nil {
		return nil
	}
	return metrics.registration.Unregister()
}
