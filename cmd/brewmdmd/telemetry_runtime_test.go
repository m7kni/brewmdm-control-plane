package main

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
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
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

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
