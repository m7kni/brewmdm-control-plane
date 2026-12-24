package obs

import (
	"context"
	"errors"
	"regexp"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/dbquery"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// DatabasePoolRole describes a fixed process pool purpose, never a DSN, login,
// host, database name or caller-provided label.
type DatabasePoolRole string

const (
	DatabaseApplication        DatabasePoolRole = "application"
	DatabaseDelivery           DatabasePoolRole = "delivery"
	DatabaseMigration          DatabasePoolRole = "migration"
	DatabaseReceiptMaintenance DatabasePoolRole = "receipt-maintenance"
)

func validDatabasePoolRole(role DatabasePoolRole) bool {
	switch role {
	case DatabaseApplication, DatabaseDelivery, DatabaseMigration, DatabaseReceiptMaintenance:
		return true
	}
	return false
}

// DatabaseTracer is intentionally in-repo rather than a general pgx telemetry
// adapter: Exec, Query and QueryRow use exact static attribution. Optional
// prepare/batch/copy/connect/acquire/release and low-level pgconn tracing are not
// implemented. Auto-prepare must not create a second per-query span. In pinned
// pgx, COPY can return after Start without End on statement-description failure;
// claiming that optional interface would create an unfinishable span.
// Only registry output and the presence of an error reach signal construction;
// args, SQL text, command tags and error contents never do.
type DatabaseTracer struct {
	tracer trace.Tracer
	role   DatabasePoolRole
}

var _ pgx.QueryTracer = (*DatabaseTracer)(nil)

func NewDatabaseTracer(role DatabasePoolRole, provider trace.TracerProvider) (*DatabaseTracer, error) {
	if !validDatabasePoolRole(role) || provider == nil {
		return nil, errors.New("database telemetry configuration is invalid")
	}
	return &DatabaseTracer{tracer: provider.Tracer("brewmdm-control-plane/database"), role: role}, nil
}

// databaseSpanKey marks a context whose span this tracer started, so
// TraceQueryEnd never ends a span it did not start (the caller's own span).
type databaseSpanKey struct{}

// transactionControl matches statements that only open, close or mark a
// transaction. They carry no information a trace needs and pgx issues them for
// every transaction.
var transactionControl = regexp.MustCompile(`(?i)^\s*(?:begin|commit|rollback|savepoint|release|start\s+transaction|end)\b`)

// TraceQueryStart starts a client span only inside a recorded trace, and never
// for transaction control. A query with no recording span in its context (an
// idle worker poll, for instance) is not exported as a single-span root trace;
// worker ticks that do work own their own span (see WorkerTick).
func (tracer *DatabaseTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !trace.SpanFromContext(ctx).IsRecording() || transactionControl.MatchString(data.SQL) {
		return ctx
	}
	return tracer.startDatabaseSpan(ctx, dbquery.Lookup(data.SQL))
}

func (tracer *DatabaseTracer) startDatabaseSpan(ctx context.Context, metadata dbquery.Metadata) context.Context {
	var span trace.Span
	ctx, span = tracer.tracer.Start(ctx, metadata.Name, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("db.system.name", "postgresql"),
		attribute.String("db.pool.role", string(tracer.role)),
		attribute.String("db.query.summary", metadata.Name),
		attribute.String("db.operation.name", metadata.Operation),
	))
	return context.WithValue(ctx, databaseSpanKey{}, span)
}

func (*DatabaseTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	span, ok := ctx.Value(databaseSpanKey{}).(trace.Span)
	if !ok {
		return
	}
	if data.Err != nil {
		span.SetAttributes(attribute.String("error.type", "unavailable"))
		span.SetStatus(codes.Error, "unavailable")
	}
	span.End()
}

// A batch is one client operation. Keep its component statements visible
// using the same closed query names as individual reads, never the SQL or arguments.
func (tracer *DatabaseTracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	if !trace.SpanFromContext(ctx).IsRecording() {
		return ctx
	}
	return tracer.startDatabaseSpan(ctx, dbquery.Metadata{Name: "postgresql.batch", Operation: "BATCH"})
}

func (*DatabaseTracer) TraceBatchQuery(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	if span, ok := ctx.Value(databaseSpanKey{}).(trace.Span); ok {
		span.AddEvent(dbquery.Lookup(data.SQL).Name)
	}
}

func (tracer *DatabaseTracer) TraceBatchEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchEndData) {
	tracer.TraceQueryEnd(ctx, conn, pgx.TraceQueryEndData{Err: data.Err})
}

// OpenDatabasePool installs tracing before any connection can be created and
// owns the observable callback until cleanup. Call cleanup instead of Pool.Close:
// it unregisters first (even if Close then blocks on acquired connections).
// Providers must already exist; snapshotting them here does not create a runtime
// or establish a CLI/provider lifecycle. Each role has one pool per provider.
func OpenDatabasePool(ctx context.Context, config *pgxpool.Config, role DatabasePoolRole, traces trace.TracerProvider, meters metric.MeterProvider) (*pgxpool.Pool, func(), error) {
	if config == nil || config.ConnConfig == nil || meters == nil {
		return nil, nil, errors.New("database telemetry configuration is invalid")
	}
	tracer, err := NewDatabaseTracer(role, traces)
	if err != nil {
		return nil, nil, err
	}
	if config.ConnConfig.Tracer != nil {
		return nil, nil, errors.New("database tracer is already configured")
	}
	config = config.Copy()
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, nil, errors.New("PostgreSQL pool could not start")
	}
	registration, err := registerDatabasePool(meters, pool, role)
	if err != nil {
		pool.Close()
		return nil, nil, errors.New("database metrics could not start")
	}
	var once sync.Once
	return pool, func() { once.Do(func() { _ = registration.Unregister(); pool.Close() }) }, nil
}

func registerDatabasePool(provider metric.MeterProvider, pool *pgxpool.Pool, role DatabasePoolRole) (metric.Registration, error) {
	meter := provider.Meter("brewmdm-control-plane/database")
	acquired, err := meter.Int64ObservableGauge("brewmdm_db_pool_acquired", metric.WithUnit("{connection}"))
	if err != nil {
		return nil, err
	}
	idle, err := meter.Int64ObservableGauge("brewmdm_db_pool_idle", metric.WithUnit("{connection}"))
	if err != nil {
		return nil, err
	}
	maximum, err := meter.Int64ObservableGauge("brewmdm_db_pool_max", metric.WithUnit("{connection}"))
	if err != nil {
		return nil, err
	}
	wait, err := meter.Float64ObservableGauge("brewmdm_db_pool_acquire_wait_cumulative_seconds", metric.WithUnit("s"), metric.WithDescription("Cumulative time waiting for successful acquires when the pool was empty; not an instantaneous wait duration"))
	if err != nil {
		return nil, err
	}
	attrs := metric.WithAttributes(attribute.String("db.pool.role", string(role)))
	return meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		stat := pool.Stat()
		observer.ObserveInt64(acquired, int64(stat.AcquiredConns()), attrs)
		observer.ObserveInt64(idle, int64(stat.IdleConns()), attrs)
		observer.ObserveInt64(maximum, int64(stat.MaxConns()), attrs)
		observer.ObserveFloat64(wait, stat.EmptyAcquireWaitTime().Seconds(), attrs)
		return nil
	}, acquired, idle, maximum, wait)
}
