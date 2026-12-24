package obs

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// RecordPolicyKeyUnavailable reports Macs that a policy publication passed over
// because the server cannot sign with the key they hold. The epoch names the
// key; it is public.
func RecordPolicyKeyUnavailable(ctx context.Context, epoch, macs int64) {
	if counter, err := otel.Meter("brewmdm-control-plane/obs").Int64Counter("brewmdm.policy.key.unavailable", metric.WithUnit("{device}")); err == nil {
		counter.Add(ctx, macs)
	}
	Logger(ctx).ErrorContext(ctx, "brewmdm.policy.key.unavailable", "brewmdm.policy.signing_epoch", epoch, "brewmdm.policy.devices", macs)
}
