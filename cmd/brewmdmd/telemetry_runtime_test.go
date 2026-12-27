package main

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

func TestServingDeliveryDeferralCountersStartAtZero(t *testing.T) {
	newCollector := func(t *testing.T) (*sdkmetric.ManualReader, *sdkmetric.MeterProvider) {
		t.Helper()
		reader := sdkmetric.NewManualReader(sdkmetric.WithTemporalitySelector(sdkmetric.CumulativeTemporalitySelector))
		provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
		return reader, provider
	}

	t.Run("serving", func(t *testing.T) {
		reader, provider := newCollector(t)
		previous := otel.GetMeterProvider()
		// The initial OTel placeholder delegates to the first installed meter.
		// Keep that delegation inert when restoring it at cleanup.
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
		otel.SetMeterProvider(provider) // as in daemon telemetry startup
		t.Cleanup(func() { otel.SetMeterProvider(previous) })

		listening := make(chan struct{})
		server := listeningNodeServer{
			server: &http.Server{
				Addr:              "127.0.0.1:0",
				ReadHeaderTimeout: time.Second,
				BaseContext: func(net.Listener) context.Context {
					close(listening)
					return context.Background()
				},
			},
			node: &servingStub{},
		}
		var serveErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveErr = server.ListenAndServe()
		}()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := server.Shutdown(ctx); err != nil {
				t.Error(err)
			}
			select {
			case <-done:
				if !errors.Is(serveErr, http.ErrServerClosed) {
					t.Errorf("serving listener exited: %v", serveErr)
				}
			case <-ctx.Done():
				t.Error("serving listener did not stop")
			}
		})
		select {
		case <-listening:
		case <-done:
			t.Fatalf("listener exited before serving: %v", serveErr)
		case <-time.After(10 * time.Second):
			t.Fatal("listener did not start serving")
		}

		// No request or delivery event is needed to export the startup zeros.
		zero := map[string]int64{"busy": 0, "timeout": 0, "unavailable": 0}
		assertDeliveryDeferralCounts(t, reader, zero)
		assertDeliveryDeferralCounts(t, reader, zero)
		if !obs.RecordDeliveryDeferred(t.Context(), obs.DeliveryDeferredTimeout) {
			t.Fatal("timeout deferral was not recorded")
		}
		if obs.RecordDeliveryDeferred(t.Context(), obs.DeliveryDeferralReason("unknown")) {
			t.Fatal("invalid deferral reason was recorded")
		}
		assertDeliveryDeferralCounts(t, reader, map[string]int64{"busy": 0, "timeout": 1, "unavailable": 0})
	})

	t.Run("isolated-gateways", func(t *testing.T) {
		reader, provider := newCollector(t)
		previous := otel.GetMeterProvider()
		for _, service := range []obs.Service{obs.ServiceMDMAssets, obs.ServiceControlPlane} {
			resource := obs.Resource{Service: service, ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}
			if _, err := obs.NewGatewayWithProviders(discardLogger(), resource, provider, tracenoop.NewTracerProvider()); err != nil {
				t.Fatal(err)
			}
			if otel.GetMeterProvider() != previous {
				otel.SetMeterProvider(previous)
				t.Fatal("isolated gateway replaced the global meter provider")
			}
			var data metricdata.ResourceMetrics
			if err := reader.Collect(t.Context(), &data); err != nil {
				t.Fatal(err)
			}
			if len(data.ScopeMetrics) != 0 {
				t.Fatal("isolated HTTP gateway published metrics before any request")
			}
		}
	})
}

func assertDeliveryDeferralCounts(t *testing.T, reader *sdkmetric.ManualReader, want map[string]int64) {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, scope := range data.ScopeMetrics {
		for _, instrument := range scope.Metrics {
			if instrument.Name != "brewmdm.delivery.deferred" {
				continue
			}
			sum, ok := instrument.Data.(metricdata.Sum[int64])
			if scope.Scope.Name != "brewmdm-control-plane/obs" || instrument.Unit != "" || !ok || !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality {
				t.Fatalf("delivery deferrals must keep their original scope and unit and export a cumulative monotonic integer sum: %+v", instrument)
			}
			for _, point := range sum.DataPoints {
				reason, ok := point.Attributes.Value("reason")
				if !ok || reason.Type() != attribute.STRING || point.Attributes.Len() != 1 {
					t.Fatalf("delivery deferral labels = %v, want only a string reason", point.Attributes)
				}
				if _, duplicate := got[reason.AsString()]; duplicate {
					t.Fatalf("duplicate delivery deferral series for %q", reason.AsString())
				}
				got[reason.AsString()] = point.Value
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("brewmdm.delivery.deferred counts = %v, want %v", got, want)
	}
}

func TestRuntimeTelemetryFiltersFormerDefaultLoggerAndClosesServerErrors(t *testing.T) {
	var mu sync.Mutex
	var messages []string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" {
			return
		}
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		body, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Error(err)
			return
		}
		var request logspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &request); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, resource := range request.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				for _, record := range scope.LogRecords {
					messages = append(messages, record.Body.GetStringValue())
				}
			}
		}
	}))
	defer server.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("BREWMDM_LOG_LEVEL", "info")
	environment := absentOIDCTestConfiguration()
	for key, value := range environment {
		t.Setenv(key, value)
	}
	process, err := config.Load(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	logger := obs.NewLogger(process.LogLevel)
	telemetry, err := obs.NewTelemetry(obs.Resource{ReleaseVersion: process.ReleaseVersion, DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, logger)
	if err != nil {
		t.Fatal(err)
	}
	process.MDM = &config.MDMConfig{}
	_, service, err := newPostureRuntime(process, &pgxpool.Pool{}, &auth.Store{}, adminapi.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(postureSweepRunner)
	// Exercise the actual former slog.Default fallback, not a separately created logger.
	runner.logger.Debug("filtered former default-slog debug")
	runner.logger.Warn("former default-slog warning")
	httpServer, err := newHTTPServer(process, "", chi.NewRouter(), httpapi.DeviceHostGateObservability{Logger: logger}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if httpServer.BaseContext == nil || httpServer.ErrorLog == nil {
		t.Fatal("HTTP server missing startup logging context")
	}
	ctx := httpServer.BaseContext(nil)
	obs.Logger(ctx).InfoContext(ctx, "server base context configured")
	httpServer.ErrorLog.Print("private request target ?token=synthetic certificate bytes")
	// Exercise the actual configured SDK error handler, including its one-shot
	// recursion guard; arbitrary exporter details must never reach records.
	// The underlying error is intentionally not passed to the configured logger.
	otel.Handle(errors.New("private request target ?token=synthetic certificate bytes"))
	otel.Handle(errors.New("private repeated SDK error"))
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := telemetry.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	all := strings.Join(messages, "\n")
	if strings.Contains(all, "filtered former") || strings.Contains(all, "private") || strings.Contains(all, "certificate bytes") {
		t.Fatalf("unfiltered runtime record: %s", all)
	}
	if strings.Count(all, "OpenTelemetry export unavailable") != 1 {
		t.Fatalf("SDK error reporting missing or recursively repeated: %s", all)
	}
	if !strings.Contains(all, "former default-slog warning") || !strings.Contains(all, "HTTP server error") || !strings.Contains(all, "server base context configured") {
		t.Fatalf("runtime records not exported: %s", all)
	}
}
