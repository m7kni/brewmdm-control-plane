package obs

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

type mdmPushCounterKey struct{}

// StartMDMPushAttempt binds one dispatch attempt, including pre-send guards and
// credential/provider failures. No APNs credentials or payload enter telemetry.
// Failure to construct its instrument refuses dispatch rather than dropping it.
func StartMDMPushAttempt(ctx context.Context) (context.Context, func(), error) {
	counter, err := otel.GetMeterProvider().Meter("brewmdm/outbound").Int64Counter("mdm.push.attempts", metric.WithUnit("{attempt}"))
	if err != nil {
		return ctx, nil, errors.New("MDM push telemetry unavailable")
	}
	ctx, span := otel.GetTracerProvider().Tracer("brewmdm/outbound").Start(ctx, "APNs push", trace.WithSpanKind(trace.SpanKindClient))
	return context.WithValue(ctx, mdmPushCounterKey{}, counter), func() { span.End() }, nil
}

// RecordMDMPushAttempt records a transport result, before durable queue completion.
// Closed vocabularies prevent provider errors and delivery secrets entering logs.
func RecordMDMPushAttempt(ctx context.Context, enrolment uuid.UUID, outcome, stage, cause string) bool {
	if enrolment == uuid.Nil {
		return false
	}
	switch outcome {
	case "delivered", "token_dead", "routing_alarm", "certificate_alarm", "retry", "unknown":
	default:
		return false
	}
	switch stage {
	case "topic", "guard", "credential", "provider", "transport", "response", "unknown", "complete":
	default:
		return false
	}
	switch cause {
	case "none", "unavailable", "timeout", "cancelled", "network", "tls", "http2", "apns":
	default:
		return false
	}
	closed := []attribute.KeyValue{attribute.String("mdm.push.outcome", outcome), attribute.String("error.stage", stage), attribute.String("error.type", cause)}
	if counter, ok := ctx.Value(mdmPushCounterKey{}).(metric.Int64Counter); ok {
		counter.Add(ctx, 1, metric.WithAttributes(closed...))
		span := trace.SpanFromContext(ctx)
		span.SetAttributes(closed...)
		span.AddEvent("mdm.push.attempt", trace.WithAttributes(append(closed, attribute.String("mdm.enrolment.id", enrolment.String()))...))
		if outcome != "delivered" {
			span.SetStatus(codes.Error, cause)
		}
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	attrs := []any{"event.kind", "mdm.push.attempt", "mdm.enrolment.id", enrolment.String(), "mdm.push.outcome", outcome, "error.stage", stage, "error.type", cause}
	if outcome == "delivered" {
		logger.InfoContext(ctx, "brewmdm.mdm.push.attempt", attrs...)
	} else {
		logger.WarnContext(ctx, "brewmdm.mdm.push.attempt", attrs...)
	}
	return true
}
