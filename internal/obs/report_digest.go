package obs

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// RecordReportDigestRecipient counts one report digest recipient's final
// outcome. The vocabulary is closed and it names no recipient or schedule.
func RecordReportDigestRecipient(ctx context.Context, outcome string) {
	switch outcome {
	case "sent", "failed", "suppressed":
	default:
		return
	}
	if counter, err := otel.Meter("brewmdm-control-plane/obs").Int64Counter("brewmdm.report.digest.recipients", metric.WithUnit("{recipient}")); err == nil {
		counter.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
	}
}
