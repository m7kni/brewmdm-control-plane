package obs

import (
	"context"
	"log/slog"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// The calling function of an unnamed store transaction belongs on the request
// server span, where a trace search for the request finds it, even when the
// transaction ran under a child span; the first failure names the caller and a
// later one in the same request does not overwrite it.
func TestTransactionCallerLandsOnTheServerSpanAndTheFirstFailureWins(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = traces.Shutdown(context.Background()) })
	meters := sdkmetric.NewMeterProvider()
	t.Cleanup(func() { _ = meters.Shutdown(context.Background()) })
	gateway, err := NewGatewayWithProviders(slog.New(slog.DiscardHandler), Resource{ReleaseVersion: "test", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo, Service: ServiceControlPlane}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	ctx, server := gateway.RequestStarted(context.Background(), MethodGet, "/synthetic", "synthetic-request")
	childCtx, child := traces.Tracer("test").Start(ctx, "child work")
	RecordTransactionFailure(WithTransactionCaller(childCtx, "example.test/pkg.firstCaller"), TransactionDomainApplication, TransactionAcquire)
	RecordTransactionFailure(WithTransactionCaller(childCtx, "example.test/pkg.secondCaller"), TransactionDomainApplication, TransactionBegin)
	child.End()
	server.End()

	var onServer []string
	for _, span := range exporter.GetSpans() {
		if span.SpanKind.String() != "server" {
			continue
		}
		attrs := attribute.NewSet(span.Attributes...)
		if v, ok := attrs.Value("code.function.name"); ok {
			onServer = append(onServer, v.AsString())
		}
	}
	if len(onServer) != 1 || onServer[0] != "example.test/pkg.firstCaller" {
		t.Fatalf("server span code.function.name = %v, want [example.test/pkg.firstCaller]", onServer)
	}
}

// A context can outlive its request: the server span has ended and no longer
// takes attributes, so the caller must land on the still-recording active span
// instead of being claimed by the finished server span and lost.
func TestTransactionCallerFallsBackToTheActiveSpanAfterTheServerSpanEnded(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = traces.Shutdown(context.Background()) })
	meters := sdkmetric.NewMeterProvider()
	t.Cleanup(func() { _ = meters.Shutdown(context.Background()) })
	gateway, err := NewGatewayWithProviders(slog.New(slog.DiscardHandler), Resource{ReleaseVersion: "test", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo, Service: ServiceControlPlane}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	ctx, server := gateway.RequestStarted(context.Background(), MethodGet, "/synthetic", "synthetic-request")
	childCtx, child := traces.Tracer("test").Start(ctx, "background work")
	server.End()
	RecordTransactionFailure(WithTransactionCaller(childCtx, "example.test/pkg.lateCaller"), TransactionDomainApplication, TransactionAcquire)
	child.End()

	var onChild []string
	for _, span := range exporter.GetSpans() {
		attrs := attribute.NewSet(span.Attributes...)
		v, ok := attrs.Value("code.function.name")
		if span.SpanKind.String() == "server" {
			if ok {
				t.Fatalf("ended server span carries code.function.name %q", v.AsString())
			}
			continue
		}
		if ok {
			onChild = append(onChild, v.AsString())
		}
	}
	if len(onChild) != 1 || onChild[0] != "example.test/pkg.lateCaller" {
		t.Fatalf("active span code.function.name = %v, want [example.test/pkg.lateCaller]", onChild)
	}
}
