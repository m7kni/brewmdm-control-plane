package obs

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// WorkerCause is the closed failure vocabulary for background worker ticks.
// Worker errors can carry SQL, row values, provider text or identifiers, so a
// producer classifies its error into one of these and drops it.
type WorkerCause string

// MaintenanceDomain names the maintenance scheduler domain a tick ran. It
// mirrors the scheduler's own closed ownership vocabulary and is a span and
// log field only, never a metric dimension.
type MaintenanceDomain string

const (
	WorkerMaintenanceScheduler          WorkerDomain      = "maintenance-scheduler"
	WorkerServiceCertificateRenewal     WorkerDomain      = "service-certificate-renewal"
	WorkerStatusSubscriptionRecompute   WorkerDomain      = "status-subscription-recomputation"
	WorkerADESyncScheduler              WorkerDomain      = "ade-sync-scheduler"
	WorkerMDMMaintenance                WorkerDomain      = "mdm-maintenance"
	WorkerMDMPushDispatch               WorkerDomain      = "mdm-push-dispatch"
	WorkerMDMProfileReconcile           WorkerDomain      = "mdm-profile-reconcile"
	WorkerMDMEnrolmentLock              WorkerDomain      = "mdm-enrolment-lock"
	WorkerInterrupted                   WorkerOutcome     = "interrupted"
	WorkerCauseUnavailable              WorkerCause       = "unavailable"
	WorkerCauseTaskFailed               WorkerCause       = "task-failed"
	WorkerCauseLeaseRenewalFailed       WorkerCause       = "lease-renewal-failed"
	WorkerCauseScheduleInvalid          WorkerCause       = "schedule-invalid"
	WorkerCauseStorageUnavailable       WorkerCause       = "storage-unavailable"
	MaintenanceDomainRetention          MaintenanceDomain = "retention"
	MaintenanceDomainTransient          MaintenanceDomain = "transient"
	MaintenanceDomainInvitation         MaintenanceDomain = "invitation"
	MaintenanceDomainQuota              MaintenanceDomain = "quota"
	MaintenanceDomainExternalDeviceMeta MaintenanceDomain = "external_device_metadata"
	MaintenanceDomainFleetTrends        MaintenanceDomain = "fleet_trends"
)

const workerMeterName = "brewmdm-control-plane/obs"

// workerTickDurationBuckets are second-scale like http.server.request.duration's,
// extended to five minutes: a maintenance task or an ADE sync run can take that long.
var workerTickDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10, 30, 60, 120, 300}

// WorkerTick measures one unit of background work. Starting one has no side
// effect: a tick that finds nothing to do ends with Idle (a debug log and a
// count, no span), so polling loops cost no trace volume. A non-idle tick has
// one root span covering the measured interval, with an outcome counter and a
// duration histogram. A synchronous outbox transaction failure can start that
// span before the tick ends so the failure has a parent.
type WorkerTick struct {
	ctx         context.Context
	domain      WorkerDomain
	maintenance MaintenanceDomain
	start       time.Time
	span        trace.Span
}

type outboxTransactionTickKey struct{}

// WithOutboxTransactionTick labels one outbox transaction. Pass only the owning
// Run tick so a failure can start the tick span, and keep the original context
// for everything outside that synchronous transaction.
func WithOutboxTransactionTick(ctx context.Context, operation TransactionOperationName, tick *WorkerTick) context.Context {
	ctx = WithTransactionOperation(ctx, operation)
	if tick == nil || tick.domain != WorkerOutbox || tick.ctx == nil {
		return ctx
	}
	return context.WithValue(ctx, outboxTransactionTickKey{}, tick)
}

func (tick *WorkerTick) transactionFailureParent(ctx context.Context) context.Context {
	if tick.span == nil {
		_, tick.span = tick.startSpan(attribute.String("worker.domain", string(tick.domain)))
	}
	return trace.ContextWithSpan(ctx, tick.span)
}

func (tick WorkerTick) startSpan(attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return otel.Tracer(workerMeterName).Start(tick.ctx, "brewmdm.worker."+string(tick.domain),
		trace.WithNewRoot(), trace.WithSpanKind(trace.SpanKindInternal), trace.WithTimestamp(tick.start), trace.WithAttributes(attrs...))
}

// StartWorkerTick begins measuring one tick. Invalid vocabulary yields a tick
// whose every ending is a quiet no-op.
func StartWorkerTick(ctx context.Context, domain WorkerDomain) WorkerTick {
	if ctx == nil || !validWorkerDomain(domain) {
		return WorkerTick{}
	}
	return WorkerTick{ctx: ctx, domain: domain, start: time.Now()}
}

// StartMaintenanceTick begins measuring one maintenance scheduler domain run.
func StartMaintenanceTick(ctx context.Context, domain MaintenanceDomain) WorkerTick {
	if !ValidMaintenanceDomain(domain) {
		return WorkerTick{}
	}
	tick := StartWorkerTick(ctx, WorkerMaintenanceScheduler)
	tick.maintenance = domain
	return tick
}

// Idle records a tick that found no work.
func (tick WorkerTick) Idle() bool { return tick.end(WorkerIdle, "") }

// Completed records a tick that did work and succeeded.
func (tick WorkerTick) Completed() bool { return tick.end(WorkerCompleted, "") }

// Failed records a tick that did work and failed with a closed cause. A
// failure that coincides with cancellation of the worker's context is a
// shutdown, not an operator fault: it is recorded as interrupted at debug.
func (tick WorkerTick) Failed(cause WorkerCause) bool {
	if !validWorkerCause(cause) {
		return false
	}
	if tick.ctx != nil && tick.ctx.Err() != nil {
		return tick.end(WorkerInterrupted, "")
	}
	return tick.end(WorkerFailed, cause)
}

func (tick WorkerTick) end(outcome WorkerOutcome, cause WorkerCause) bool {
	if tick.ctx == nil || !validWorkerDomain(tick.domain) {
		return false
	}
	ctx := tick.ctx
	finished := time.Now()
	metricAttributes := []attribute.KeyValue{attribute.String("domain", string(tick.domain)), attribute.String("outcome", string(outcome))}
	fields := []any{"event.kind", string(EventWorkerTick), "worker.domain", string(tick.domain), "worker.outcome", string(outcome)}
	if tick.maintenance != "" {
		fields = append(fields, "maintenance.domain", string(tick.maintenance))
	}
	if cause != "" {
		fields = append(fields, "error.type", string(cause))
	}
	if outcome != WorkerIdle {
		spanAttributes := []attribute.KeyValue{attribute.String("worker.domain", string(tick.domain)), attribute.String("worker.outcome", string(outcome))}
		if tick.maintenance != "" {
			spanAttributes = append(spanAttributes, attribute.String("maintenance.domain", string(tick.maintenance)))
		}
		span := tick.span
		if span == nil {
			ctx, span = tick.startSpan(spanAttributes...)
		} else {
			ctx = trace.ContextWithSpan(ctx, span)
			span.SetAttributes(attribute.String("worker.outcome", string(outcome)))
		}
		if cause != "" {
			span.SetAttributes(attribute.String("error.type", string(cause)))
			span.SetStatus(codes.Error, "")
		}
		defer span.End(trace.WithTimestamp(finished))
		if histogram, err := otel.Meter(workerMeterName).Float64Histogram("brewmdm.worker.tick.duration", metric.WithUnit("s"), metric.WithExplicitBucketBoundaries(workerTickDurationBuckets...)); err == nil {
			histogram.Record(ctx, finished.Sub(tick.start).Seconds(), metric.WithAttributes(metricAttributes...))
		}
	}
	if cause != "" {
		metricAttributes = append(metricAttributes, attribute.String("cause", string(cause)))
	}
	if counter, err := otel.Meter(workerMeterName).Int64Counter("brewmdm.worker.ticks", metric.WithUnit("{tick}")); err == nil {
		counter.Add(ctx, 1, metric.WithAttributes(metricAttributes...))
	}
	if logger := loggerFromContext(ctx); logger != nil {
		level := slog.LevelDebug
		if outcome == WorkerFailed {
			level = slog.LevelWarn
		}
		logger.Log(ctx, level, "brewmdm.worker.tick", fields...)
	}
	return true
}

// RecordWorkerTick records a worker lifecycle outcome as a log line only. A
// failure is visible at the default info level; every other outcome is debug.
// Per-tick spans and metrics come from StartWorkerTick.
func RecordWorkerTick(ctx context.Context, domain WorkerDomain, outcome WorkerOutcome) bool {
	if !validWorkerDomain(domain) || !validWorkerOutcome(outcome) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	if outcome == WorkerFailed {
		logger.WarnContext(ctx, "brewmdm.worker.tick", "event.kind", string(EventWorkerTick), "worker.domain", string(domain), "worker.outcome", string(outcome), "error.type", string(WorkerCauseUnavailable))
		return true
	}
	logger.DebugContext(ctx, "brewmdm.worker.tick", "event.kind", string(EventWorkerTick), "worker.domain", string(domain), "worker.outcome", string(outcome))
	return true
}

// ValidMaintenanceDomain reports whether domain belongs to the maintenance
// scheduler's closed vocabulary.
func ValidMaintenanceDomain(domain MaintenanceDomain) bool {
	switch domain {
	case MaintenanceDomainRetention, MaintenanceDomainTransient, MaintenanceDomainInvitation, MaintenanceDomainQuota, MaintenanceDomainExternalDeviceMeta, MaintenanceDomainFleetTrends:
		return true
	}
	return false
}

func validWorkerDomain(domain WorkerDomain) bool {
	switch domain {
	case WorkerOutbox, WorkerMagicLink, WorkerRecovery, WorkerReport, WorkerMaintenance, WorkerMDMLayerComposer,
		WorkerMaintenanceScheduler, WorkerServiceCertificateRenewal, WorkerStatusSubscriptionRecompute, WorkerADESyncScheduler,
		WorkerMDMMaintenance, WorkerMDMPushDispatch, WorkerMDMProfileReconcile, WorkerMDMEnrolmentLock:
		return true
	}
	return false
}

func validWorkerOutcome(outcome WorkerOutcome) bool {
	switch outcome {
	case WorkerStarted, WorkerIdle, WorkerCompleted, WorkerFailed, WorkerInterrupted:
		return true
	}
	return false
}

func validWorkerCause(cause WorkerCause) bool {
	switch cause {
	case WorkerCauseUnavailable, WorkerCauseTaskFailed, WorkerCauseLeaseRenewalFailed, WorkerCauseScheduleInvalid, WorkerCauseStorageUnavailable:
		return true
	}
	return false
}
